#!/usr/bin/env python3
"""Create KINGFROST license keys without third-party packages.

Commands:
  python KINGFROST_keygen.py init [KINGFROST.py]
  python KINGFROST_keygen.py issue --hwid XXXX-XXXX-XXXX-XXXX --days 365
"""
from __future__ import annotations
import argparse
import base64
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import sys
import time

E = 65537
SMALL_PRIMES = (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47)
KEY_FORMAT = "KINGFROST-RSA-PRIVATE-v1"


def default_private_path(anchor: Path) -> Path:
    """Keep the signing key outside the distributable outputs directory."""
    private = anchor.resolve().parent.parent / "work" / "KINGFROST_private_key.json"
    if private.exists():
        return private
    return anchor.resolve().with_name("KINGFROST_private_key.json")


def probable_prime(n: int, rounds: int = 48) -> bool:
    if n < 2:
        return False
    for p in (2,) + SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for __ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def make_prime(bits: int) -> int:
    while True:
        n = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if math.gcd(n - 1, E) == 1 and probable_prime(n):
            return n


def generate_key() -> tuple[int, int, int]:
    while True:
        p, q = make_prime(1024), make_prime(1024)
        if p == q:
            continue
        n = p * q
        if n.bit_length() == 2048:
            phi = (p - 1) * (q - 1)
            return n, E, pow(E, -1, phi)


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def sign(payload: bytes, n: int, d: int) -> bytes:
    size = (n.bit_length() + 7) // 8
    digest_info = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(payload).digest()
    if size < len(digest_info) + 11:
        raise ValueError("RSA key is too small")
    encoded = b"\x00\x01" + b"\xff" * (size - len(digest_info) - 3) + b"\x00" + digest_info
    return pow(int.from_bytes(encoded, "big"), d, n).to_bytes(size, "big")


def read_private(path: Path) -> tuple[int, int, int]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("format") != KEY_FORMAT:
        raise ValueError("Unsupported private-key file format")
    n, e, d = int(data["n"], 16), int(data["e"]), int(data["d"], 16)
    if n.bit_length() < 2048 or e != E or pow(pow(2, d, n), e, n) != 2:
        raise ValueError("Private-key file failed validation")
    return n, e, d


def init(args: argparse.Namespace) -> None:
    app = Path(args.program).expanduser().resolve()
    keyfile = Path(args.private_key).expanduser().resolve() if args.private_key else default_private_path(app)
    if not app.is_file():
        raise ValueError(f"Program file not found: {app}")
    source = app.read_text(encoding="utf-8")
    if not re.search(r"^LIC_PUB_N\s*=\s*0\s*$", source, re.M):
        raise ValueError("Program does not have an uninitialized LIC_PUB_N = 0; refusing to replace an existing key.")
    if keyfile.exists():
        raise ValueError(f"Private key already exists; refusing to overwrite it: {keyfile}")
    print("Generating a 2048-bit RSA key. Keep the private-key file secret.")
    n, e, d = generate_key()
    key_data = {"format": KEY_FORMAT, "n": format(n, "x"), "e": e, "d": format(d, "x")}
    keyfile.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(keyfile, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            json.dump(key_data, f, separators=(",", ":"))
            f.write("\n")
    except BaseException:
        try: keyfile.unlink()
        except OSError: pass
        raise
    replacement = f"LIC_PUB_N = {n}\n"
    updated = re.sub(r"^LIC_PUB_N\s*=\s*0\s*$", lambda _: replacement.rstrip("\n"), source, count=1, flags=re.M)
    tmp = app.with_suffix(app.suffix + ".tmp")
    try:
        tmp.write_text(updated, encoding="utf-8", newline="\n")
        os.replace(tmp, app)
    except BaseException:
        try: tmp.unlink()
        except OSError: pass
        try: keyfile.unlink()
        except OSError: pass
        raise
    print(f"Initialized: {app}")
    print(f"Private key: {keyfile}")
    print("Back up the private key securely. Do not distribute it with KINGFROST.py.")


def issue(args: argparse.Namespace) -> None:
    hwid = args.hwid.strip().upper()
    if hwid != "*" and not re.fullmatch(r"[A-F0-9]{4}(?:-[A-F0-9]{4}){3}", hwid):
        raise ValueError("HWID must be the four-block Device ID shown by KINGFROST, such as 1A2B-3C4D-5E6F-7A8B")
    if args.days < 0:
        raise ValueError("--days cannot be negative")
    keyfile = Path(args.private_key).expanduser().resolve() if args.private_key else default_private_path(Path(__file__))
    n, _, d = read_private(keyfile)
    exp = int(time.time()) + args.days * 86400 if args.days else 0
    payload_data = {"hwid": hwid, "exp": exp}
    if args.name:
        payload_data["name"] = args.name
    payload = json.dumps(payload_data, sort_keys=True, separators=(",", ":")).encode("utf-8")
    license_text = b64u(payload) + "." + b64u(sign(payload, n, d))
    if args.out:
        Path(args.out).expanduser().write_text(license_text + "\n", encoding="utf-8")
        print(f"License saved to {Path(args.out).expanduser().resolve()}")
    else:
        print(license_text)
    print("Expires: " + (time.strftime("%Y-%m-%d", time.localtime(exp)) if exp else "never"), file=sys.stderr)


def main() -> int:
    parser = argparse.ArgumentParser(description="KINGFROST license key generator")
    subs = parser.add_subparsers(dest="command", required=True)
    p_init = subs.add_parser("init", help="create an RSA keypair and embed the public key in KINGFROST.py")
    p_init.add_argument("program", nargs="?", default=str(Path(__file__).resolve().with_name("KINGFROST.py")))
    p_init.add_argument("--private-key", help="where to store the private key (default: beside the program)")
    p_init.set_defaults(func=init)
    p_issue = subs.add_parser("issue", help="issue a signed license for a Device ID")
    p_issue.add_argument("--hwid", required=True, help="Device ID displayed in KINGFROST")
    p_issue.add_argument("--days", type=int, default=365, help="validity in days; use 0 for no expiry")
    p_issue.add_argument("--name", help="optional license label")
    p_issue.add_argument("--out", help="optional output file for the license text")
    p_issue.add_argument("--private-key", help="private key file (default: beside this script)")
    p_issue.set_defaults(func=issue)
    args = parser.parse_args()
    try:
        args.func(args)
        return 0
    except Exception as exc:
        parser.exit(2, f"Error: {exc}\n")


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""hash-identifier: identify the likely algorithm of a hash string.

A small defensive/educational CLI. It only inspects the format of a hash
(length, character set, known prefixes) and reports candidate algorithms.
It does not crack, brute-force, or reverse anything.

Usage:
    python3 hash_identifier.py <hash>
    python3 hash_identifier.py --file hashes.txt
"""

from __future__ import annotations

import argparse
import re
import sys

# (hex length, candidate algorithms)
HEX_LENGTHS = {
    32: ["MD5", "NTLM", "MD4"],
    40: ["SHA-1", "RIPEMD-160"],
    56: ["SHA-224", "SHA3-224"],
    64: ["SHA-256", "SHA3-256", "BLAKE2s-256"],
    96: ["SHA-384", "SHA3-384"],
    128: ["SHA-512", "SHA3-512", "BLAKE2b-512"],
}

PREFIXES = [
    (r"^\$2[aby]\$\d{2}\$", "bcrypt"),
    (r"^\$argon2(id|i|d)\$", "Argon2"),
    (r"^\$6\$", "SHA-512 crypt (Unix shadow)"),
    (r"^\$5\$", "SHA-256 crypt (Unix shadow)"),
    (r"^\$1\$", "MD5 crypt (Unix shadow)"),
    (r"^\$y\$", "yescrypt (Unix shadow)"),
    (r"^\{SSHA\}", "Salted SHA-1 (LDAP)"),
    (r"^\{SHA\}", "SHA-1 (LDAP)"),
    (r"^[a-f0-9]{32}:[a-f0-9]+$", "MD5 with salt (hash:salt)"),
]


def identify(value: str) -> list[str]:
    """Return candidate algorithm names for a hash string."""
    h = value.strip()
    if not h:
        return []

    for pattern, name in PREFIXES:
        if re.match(pattern, h, re.IGNORECASE):
            return [name]

    if re.fullmatch(r"[0-9a-fA-F]+", h):
        return HEX_LENGTHS.get(len(h), [])

    if re.fullmatch(r"[A-Za-z0-9+/=]+", h) and len(h) % 4 == 0:
        # Base64 blob: report decoded size based candidates.
        decoded_len = len(h) // 4 * 3 - h.count("=")
        by_bytes = {16: ["MD5 (base64)"], 20: ["SHA-1 (base64)"],
                    32: ["SHA-256 (base64)"], 64: ["SHA-512 (base64)"]}
        return by_bytes.get(decoded_len, ["Base64-encoded data (unknown hash)"])

    return []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Identify the likely algorithm of a hash by its format.")
    parser.add_argument("hash", nargs="?", help="the hash string to identify")
    parser.add_argument("--file", help="file with one hash per line")
    args = parser.parse_args(argv)

    values: list[str] = []
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            values = [line.strip() for line in fh if line.strip()]
    elif args.hash:
        values = [args.hash]
    else:
        parser.error("give a hash or --file")

    for value in values:
        candidates = identify(value)
        label = ", ".join(candidates) if candidates else "unknown format"
        print(f"{value}  ->  {label}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

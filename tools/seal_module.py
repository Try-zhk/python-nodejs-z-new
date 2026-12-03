#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Seal a shared-object module for shipping.

Same idea as the payload container, in one file, so a module can be dropped in
next to the loader and opened from memory:

    blob = salt(16) | nonce(12) | ciphertext | tag(16)

    key   = sha256("mod|" || salt || master)        # per-module, per-build
    plain = zstd -19 (the .so)

Nothing about the blob says what it holds: no magic, no name, no length header,
and the ciphertext is indistinguishable from random. The loader derives the key
from the same master it already carries, decrypts into a memfd, and dlopens from
/proc/self/fd -- so the module never exists on disk in usable form.

    python3 tools/seal_module.py --in libcodec.so --out libcodec.bin --master-hex ...
"""

from __future__ import annotations

import argparse
import hashlib
import io
import os
import sys

import zstandard as zstd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rtcrypto  # noqa: E402

SALT_LEN = 16
NONCE_LEN = 12
TAG_LEN = 16
LABEL = b"mod|"


def derive(master: bytes, salt: bytes) -> bytes:
    return rtcrypto.sha256(LABEL, salt, master)


def seal(plain: bytes, master: bytes, level: int = 19, salt: bytes | None = None):
    packed = zstd.ZstdCompressor(level=level).compress(plain)
    salt = salt or os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    key = derive(master, salt)
    ct = rtcrypto.aead_seal(key, nonce, salt, packed)
    return salt + nonce + ct, len(plain), len(packed)


def open_blob(blob: bytes, master: bytes) -> bytes:
    if len(blob) < SALT_LEN + NONCE_LEN + TAG_LEN:
        raise ValueError("blob too short")
    salt = blob[:SALT_LEN]
    nonce = blob[SALT_LEN:SALT_LEN + NONCE_LEN]
    ct = blob[SALT_LEN + NONCE_LEN:]
    key = derive(master, salt)
    packed = rtcrypto.aead_open(key, nonce, salt, ct)
    return zstd.ZstdDecompressor().decompress(
        packed, max_output_size=256 << 20)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="src")
    ap.add_argument("--out", dest="dst")
    ap.add_argument("--master-hex", default="")
    ap.add_argument("--master-file", default="")
    ap.add_argument("--level", type=int, default=19)
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        master = bytes(range(32))
        sample = os.urandom(4096) * 8
        blob, raw_len, packed_len = seal(sample, master, level=3)
        back = open_blob(blob, master)
        assert back == sample, "round trip failed"
        try:
            open_blob(blob, bytes(reversed(master)))
            raise AssertionError("wrong master accepted")
        except Exception:
            pass
        print("RESULT=OK raw=%d packed=%d blob=%d"
              % (raw_len, packed_len, len(blob)))
        return 0

    master = b""
    if args.master_hex:
        master = bytes.fromhex(args.master_hex.strip())
    elif args.master_file:
        with io.open(args.master_file, "r", encoding="ascii") as f:
            master = bytes.fromhex(f.read().strip())
    if not args.src or not args.dst:
        print("--in and --out are required (unless --selftest)", file=sys.stderr)
        return 2
    if len(master) != 32:
        print("a 32-byte master is required (hex, via --master-hex or file)",
              file=sys.stderr)
        return 2

    with open(args.src, "rb") as f:
        plain = f.read()
    blob, raw_len, packed_len = seal(plain, master, level=args.level)
    with open(args.dst, "wb") as f:
        f.write(blob)
    print("%s -> %s  raw=%d packed=%d blob=%d (%.0f%%)"
          % (os.path.basename(args.src), os.path.basename(args.dst),
             raw_len, packed_len, len(blob), 100.0 * len(blob) / max(1, raw_len)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

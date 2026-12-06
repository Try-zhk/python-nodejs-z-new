#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Seal a shared-object module for shipping.

Container (v4):

    "RTM4" | salt(16) | nonce(8) | XOR( zstd(image) )

    key       = sha256("mod|" || salt || master)
    keystream = 64 KiB, sha256(key || nonce || u32le(block)) for 2048 blocks
    body      = packed XOR keystream            (the stream repeats)

Why not a real AEAD any more: the launcher has to open this file in pure Python
(or pure JS) before anything else runs, and a per-byte ChaCha20 keystream plus
Poly1305 costs whole seconds on a 16 MB module -- every start. This format costs
two things only: 2048 sha256 calls (C) and one big-int XOR per 64 KiB slice,
which is tens of milliseconds for the same file.

The stream is obfuscation, not encryption: a repeated keystream leaks equality
of ciphertext blocks, and the key ships inside the launcher. That was already
true of the previous container (the README says so); the goal here is only that
the file is not recognisably an ELF or a zstd frame on disk. Integrity comes
from the zstd frame and the ELF check in the launcher, not from a MAC.

    python3 tools/seal_module.py --in libcodec.so --out libcodec.bin --master-hex ...
"""

from __future__ import annotations

import argparse
import hashlib
import io
import os
import sys

import zstandard as zstd

MAGIC = b"RTM4"
SALT_LEN = 16
NONCE_LEN = 8
HEADER_LEN = len(MAGIC) + SALT_LEN + NONCE_LEN
STREAM_LEN = 64 << 10
LABEL = b"mod|"


def keystream(key: bytes, nonce: bytes) -> bytes:
    blocks = [
        hashlib.sha256(key + nonce + i.to_bytes(4, "little")).digest()
        for i in range(STREAM_LEN // 32)
    ]
    return b"".join(blocks)


def xor_stream(data: bytes, stream: bytes) -> bytes:
    """XOR data with a repeating keystream, in big-int slices."""
    n = len(data)
    slen = len(stream)
    out = bytearray(n)
    for off in range(0, n, slen):
        end = min(off + slen, n)
        a = int.from_bytes(data[off:end], "little")
        s = int.from_bytes(stream[: end - off], "little")
        out[off:end] = (a ^ s).to_bytes(end - off, "little")
    return bytes(out)


def stream_for(master: bytes, salt: bytes, nonce: bytes) -> bytes:
    key = hashlib.sha256(LABEL + salt + master).digest()
    return keystream(key, nonce)


def seal(plain: bytes, master: bytes, level: int = 19):
    packed = zstd.ZstdCompressor(level=level).compress(plain)
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    body = xor_stream(packed, stream_for(master, salt, nonce))
    return MAGIC + salt + nonce + body, len(plain), len(packed)


def open_blob(blob: bytes, master: bytes) -> bytes:
    if len(blob) < HEADER_LEN or blob[: len(MAGIC)] != MAGIC:
        raise ValueError("not a module container")
    salt = blob[len(MAGIC): len(MAGIC) + SALT_LEN]
    nonce = blob[len(MAGIC) + SALT_LEN: HEADER_LEN]
    body = blob[HEADER_LEN:]
    packed = xor_stream(body, stream_for(master, salt, nonce))
    return zstd.ZstdDecompressor().decompress(packed, max_output_size=256 << 20)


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
        assert blob[: len(MAGIC)] == MAGIC, "bad magic"
        assert open_blob(blob, master) == sample, "round trip failed"
        try:
            open_blob(blob, bytes(reversed(master)))
        except Exception:
            pass
        else:
            raise AssertionError("wrong master accepted")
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

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Seal a shared-object module for shipping.

Container (v5):

    salt(16) | nonce(8) | XOR( zstd(image) )

v5 drops the v4 "RTM4" magic: a fixed 4-byte tag at offset 0 of every module
file is a cross-deployment fingerprint, readable without any key. With no
magic the file starts with the random salt, so one deployment's module is
indistinguishable from any other random-looking blob. Readers still accept
v4 ("RTM4" | salt | nonce | body) so already-downloaded modules load once
more; the v4/v5 branch is just the first four bytes.

    key       = sha256("mod|" || salt || master)
    keystream = per 64 KiB chunk, shake256(key || nonce || u32le(chunk)),
                64 KiB out; the chunk index is part of the hash, so no two
                chunks share a stream
    body      = packed XOR keystream            (no repeat within a file)

v4 blobs (RTM4) still use the old stream -- 64 KiB, sha256(key || nonce ||
u32le(block)), repeated over the whole body -- because already-downloaded
v4 modules must keep loading. v5 is unshipped, so changing its stream is
free; the v4/v5 branch is just the first four bytes.

Why not a real AEAD any more: the launcher has to open this file in pure Python
(or pure JS) before anything else runs, and a per-byte ChaCha20 keystream plus
Poly1305 costs whole seconds on a 16 MB module -- every start. This format costs
two things only: one SHAKE-256 call per 64 KiB chunk and one big-int XOR per
chunk, which is ~0.1 s Python / ~0.3 s Node for a 25 MB module (measured in the
blue-round-2 verification; the first draft used one SHA-256 per 32-byte block
and cost 0.84 s / 2.3 s, which is why the stream is an XOF now).

The stream is obfuscation, not encryption: the key ships inside the launcher.
That was already true of the previous container (the README says so); the goal
here is only that the file is not recognisably an ELF or a zstd frame on disk.
Integrity comes from the zstd frame and the ELF check in the launcher, not
from a MAC. What the per-chunk stream buys over the old repeating one: two
identical plaintext blocks at different offsets no longer encrypt to the
same ciphertext, so the file no longer leaks the module's internal repetition
(identical 64 KiB pages, zero padding) to anyone who can read it.

    python3 tools/seal_module.py --in libcodec.so --out libcodec.bin --master-hex ...
"""

from __future__ import annotations

import argparse
import hashlib
import io
import os
import sys

import zstandard as zstd

MAGIC = b"RTM4"  # v4 only: kept so readers can still open old blobs
SALT_LEN = 16
NONCE_LEN = 8
HEADER_LEN = SALT_LEN + NONCE_LEN  # v5 header: salt | nonce, no magic
V4_HEADER_LEN = len(MAGIC) + SALT_LEN + NONCE_LEN
STREAM_LEN = 64 << 10
LABEL = b"mod|"


def keystream(key: bytes, nonce: bytes, chunk: int) -> bytes:
    """One 64 KiB chunk of the v5 stream. The chunk index is hashed in,
    so two chunks of one file never share a stream. SHAKE-256 is an XOF:
    one call yields the whole chunk, which is ~9x faster than one SHA-256
    per 32-byte block (measured: 0.10 s vs 0.84 s for 25 MB)."""
    return hashlib.shake_256(
        key + nonce + chunk.to_bytes(4, "little")).digest(STREAM_LEN)


def keystream_v4(key: bytes, nonce: bytes) -> bytes:
    """The old repeating stream, for v4 blobs only. It has no chunk index,
    so it repeats every 64 KiB -- kept so already-downloaded v4 modules
    still open."""
    return b"".join(
        hashlib.sha256(key + nonce + i.to_bytes(4, "little")).digest()
        for i in range(STREAM_LEN // 32)
    )


def xor_stream(data: bytes, stream: bytes) -> bytes:
    """XOR data with a repeating keystream, in big-int slices. v4 only."""
    n = len(data)
    slen = len(stream)
    out = bytearray(n)
    for off in range(0, n, slen):
        end = min(off + slen, n)
        a = int.from_bytes(data[off:end], "little")
        s = int.from_bytes(stream[: end - off], "little")
        out[off:end] = (a ^ s).to_bytes(end - off, "little")
    return bytes(out)


def xor_chunked(data: bytes, key: bytes, nonce: bytes) -> bytes:
    """XOR data with the v5 per-chunk keystream: every 64 KiB chunk gets
    its own stream, so identical plaintext blocks at different offsets
    encrypt differently."""
    n = len(data)
    out = bytearray(n)
    for off in range(0, n, STREAM_LEN):
        end = min(off + STREAM_LEN, n)
        stream = keystream(key, nonce, off // STREAM_LEN)
        a = int.from_bytes(data[off:end], "little")
        s = int.from_bytes(stream[: end - off], "little")
        out[off:end] = (a ^ s).to_bytes(end - off, "little")
    return bytes(out)


def stream_for(master: bytes, salt: bytes, nonce: bytes) -> bytes:
    """The v4 stream for a master/salt/nonce. v4 only."""
    key = hashlib.sha256(LABEL + salt + master).digest()
    return keystream_v4(key, nonce)


def key_for(master: bytes, salt: bytes) -> bytes:
    return hashlib.sha256(LABEL + salt + master).digest()


def seal(plain: bytes, master: bytes, level: int = 19):
    packed = zstd.ZstdCompressor(level=level).compress(plain)
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    body = xor_chunked(packed, key_for(master, salt), nonce)
    return salt + nonce + body, len(plain), len(packed)


def split_blob(blob: bytes):
    """Return (salt, nonce, body) for a v5 blob, or a v4 blob (RTM4 prefix)."""
    if len(blob) < HEADER_LEN:
        raise ValueError("not a module container")
    if blob[: len(MAGIC)] == MAGIC:
        if len(blob) < V4_HEADER_LEN:
            raise ValueError("not a module container")
        return (blob[len(MAGIC): len(MAGIC) + SALT_LEN],
                blob[len(MAGIC) + SALT_LEN: V4_HEADER_LEN],
                blob[V4_HEADER_LEN:])
    return blob[:SALT_LEN], blob[SALT_LEN:HEADER_LEN], blob[HEADER_LEN:]


def open_blob(blob: bytes, master: bytes) -> bytes:
    if blob[: len(MAGIC)] == MAGIC and len(blob) >= V4_HEADER_LEN:
        # v4: the old repeating stream.
        salt, nonce, body = split_blob(blob)
        packed = xor_stream(body, stream_for(master, salt, nonce))
    else:
        salt, nonce, body = split_blob(blob)
        packed = xor_chunked(body, key_for(master, salt), nonce)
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
        assert blob[: len(MAGIC)] != MAGIC, "v5 must not carry the magic"
        assert open_blob(blob, master) == sample, "round trip failed"
        # v5 must not repeat the stream: two identical 64 KiB plaintext
        # blocks at different offsets encrypt differently. (Checked on the
        # raw xor, not the seal: zstd would compress the repetition away
        # before it ever reached the stream.)
        key = key_for(master, os.urandom(SALT_LEN))
        nonce = os.urandom(NONCE_LEN)
        twin = b"\x00" * (2 * STREAM_LEN)
        enc = xor_chunked(twin, key, nonce)
        assert enc[:STREAM_LEN] != enc[STREAM_LEN:], "v5 stream repeats"
        assert xor_chunked(enc, key, nonce) == twin, "chunked round trip failed"
        # ...while the v4 stream still does repeat (that is the compat
        # behaviour, and why v4 is only kept for already-downloaded blobs).
        v4s = stream_for(master, os.urandom(SALT_LEN), nonce)
        assert xor_stream(twin, v4s)[:STREAM_LEN] == xor_stream(twin, v4s)[STREAM_LEN:]
        # v4 blob (old layout) still opens: already-downloaded modules
        # must load once more instead of failing the next start.
        salt = os.urandom(SALT_LEN)
        nonce = os.urandom(NONCE_LEN)
        packed = zstd.ZstdCompressor(level=3).compress(sample)
        v4 = MAGIC + salt + nonce + xor_stream(packed, stream_for(master, salt, nonce))
        assert open_blob(v4, master) == sample, "v4 compat failed"
        try:
            open_blob(blob, bytes(reversed(master)))
        except Exception:
            pass
        else:
            raise AssertionError("wrong master accepted")
        try:
            open_blob(b"short", master)
        except ValueError:
            pass
        else:
            raise AssertionError("short blob accepted")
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

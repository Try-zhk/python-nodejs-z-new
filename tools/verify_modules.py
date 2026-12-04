#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify_modules.py -- decode every packed module independently and compare.

    python3 tools/verify_modules.py --dir build/modules-x86/payload \
        --core librt-core-x86.so --tunnel librt-tun-x86.so \
        --stealth librt-stl-x86.so --gcm3 build/gcm3 --zstd "$(command -v zstd)"

This is the gate that catches a pack step that "succeeded" while writing a blob
the loader cannot decode. It re-derives each module's key from the shard table
the same way loader_multi.c does, decrypts with gcm3, inflates with zstd, and
compares the SHA-256 against the source library.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from pack_modules import SLOTS, compose_key  # noqa: E402

HEADER_LEN = 20
NONCE_LEN = 12
TAG_LEN = 16


def read_shards(payload_dir: str) -> list[bytes]:
    """Parse loader_key.h back into the shard table."""
    path = os.path.join(payload_dir, "loader_key.h")
    if not os.path.isfile(path):
        raise SystemExit("missing %s" % path)

    shards: list[bytes] = []
    with open(path, "r", encoding="ascii") as f:
        for line in f:
            line = line.strip()
            if not line.startswith("{") or "0x" not in line:
                continue
            body = line.strip("{}, ")
            parts = [p.strip() for p in body.split(",") if p.strip()]
            if len(parts) != 4:
                continue
            shards.append(bytes(int(p, 16) for p in parts))
    if len(shards) != 8:
        raise SystemExit("loader_key.h has %d shards, expected 8" % len(shards))
    return shards


def gcm_decrypt(gcm_bin: str, cipher: bytes, key: bytes, nonce: bytes,
                aad: bytes) -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        pin = os.path.join(tmp, "cipher.bin")
        pout = os.path.join(tmp, "plain.bin")
        pkey = os.path.join(tmp, "key.bin")
        pnonce = os.path.join(tmp, "nonce.bin")
        paad = os.path.join(tmp, "aad.bin")
        for path, blob in ((pin, cipher), (pkey, key), (pnonce, nonce),
                           (paad, aad)):
            with open(path, "wb") as f:
                f.write(blob)
        proc = subprocess.run(
            [gcm_bin, "dec", pin, pout, pkey, pnonce, paad],
            capture_output=True, check=False,
        )
        if proc.returncode != 0:
            raise SystemExit(
                "gcm3 dec failed: %s" % proc.stderr.decode("utf-8", "replace")
            )
        with open(pout, "rb") as f:
            return f.read()


def inflate(zstd_bin: str, data: bytes) -> bytes:
    proc = subprocess.run(
        [zstd_bin, "-q", "-d", "-c"],
        input=data, capture_output=True, check=False,
    )
    if proc.returncode != 0:
        raise SystemExit(
            "zstd -d failed: %s" % proc.stderr.decode("utf-8", "replace")
        )
    return proc.stdout


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--core", required=True)
    ap.add_argument("--tunnel", required=True)
    ap.add_argument("--stealth", required=True)
    ap.add_argument("--gcm3", required=True)
    ap.add_argument("--zstd", required=True)
    args = ap.parse_args()

    sources = {
        "core": args.core,
        "tunnel": args.tunnel,
        "stealth": args.stealth,
    }

    shards = read_shards(args.dir)

    meta_path = os.path.join(args.dir, "meta.json")
    if not os.path.isfile(meta_path):
        raise SystemExit("missing %s" % meta_path)
    with open(meta_path, "r", encoding="ascii") as f:
        meta = json.load(f)

    failures = 0
    for idx, slot in enumerate(SLOTS):
        blob_path = os.path.join(args.dir, "m%d.bin" % idx)
        if not os.path.isfile(blob_path):
            print("[m%d] %-7s MISSING %s" % (idx, slot, blob_path))
            failures += 1
            continue

        with open(blob_path, "rb") as f:
            blob = f.read()
        if len(blob) < HEADER_LEN + TAG_LEN:
            print("[m%d] %-7s truncated" % (idx, slot))
            failures += 1
            continue
        if blob[:4] != b"LRTP" or blob[4] != 2 or blob[5] != 0:
            print("[m%d] %-7s bad header" % (idx, slot))
            failures += 1
            continue

        reserved = int.from_bytes(blob[6:8], "little")
        nonce = blob[8:HEADER_LEN]
        aad = blob[:HEADER_LEN]
        cipher = blob[HEADER_LEN:]

        key = compose_key(shards, reserved)
        packed = gcm_decrypt(args.gcm3, cipher, key, nonce, aad)
        plain = inflate(args.zstd, packed)

        with open(sources[slot], "rb") as f:
            want = f.read()

        got_sha = hashlib.sha256(plain).hexdigest()
        want_sha = hashlib.sha256(want).hexdigest()
        if got_sha != want_sha:
            print("[m%d] %-7s SHA MISMATCH %s != %s"
                  % (idx, slot, got_sha[:16], want_sha[:16]))
            failures += 1
            continue

        if meta["slots"][slot]["blob_sha256"] != hashlib.sha256(blob).hexdigest():
            print("[m%d] %-7s metadata disagreement" % (idx, slot))
            failures += 1
            continue

        print("[m%d] %-7s OK  %9d bytes plain  %9d bytes blob  sha %s"
              % (idx, slot, len(plain), len(blob), want_sha[:16]))

    if failures:
        print("FAILED: %d module(s)" % failures, file=sys.stderr)
        return 1
    print("all modules verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

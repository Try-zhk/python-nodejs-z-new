#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pack_modules.py -- build the three-module payload container.

    python3 tools/pack_modules.py \
        --core  build/librt-core-x86.so \
        --tunnel build/librt-tun-x86.so \
        --stealth build/librt-stl-x86.so \
        --outdir build/modules \
        --zstd "$(command -v zstd)"

Writes into --outdir:

    m0.bin .. m2.bin        the three encrypted module blobs
    loader_key.h            masked shard table shared by every module
    meta.json               sizes and digests for the audit step

Each module is compressed, encrypted and staged on its own. The key material is
one shard table for the whole build, but the *order* the shards are assembled in
is selected by a per-module reserved word carried in that module's header.
Extracting one module therefore yields neither the others' plaintext nor a
usable key: the header is the only thing that says how to unshuffle.

Slot order is fixed: 0 core, 1 tunnel, 2 stealth. tools/loader_multi.c maps them
in the same order.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

WINDOW_LOG = 21
LEVEL = 22

SLOTS = ("core", "tunnel", "stealth")


# ---------------------------------------------------------------------------
# compression
# ---------------------------------------------------------------------------

def compress(data: bytes, zstd_bin: str | None) -> bytes:
    if not zstd_bin:
        raise SystemExit("no compressor: pass --zstd <path>")
    proc = subprocess.run(
        [zstd_bin, "-q", "-f", "--ultra", "-%d" % LEVEL,
         "--long=%d" % WINDOW_LOG, "-c"],
        input=data, capture_output=True, check=False,
    )
    if proc.returncode != 0:
        raise SystemExit("zstd failed: %s" % proc.stderr.decode("utf-8", "replace"))
    return proc.stdout


# ---------------------------------------------------------------------------
# key material
# ---------------------------------------------------------------------------

def compose_key(shards: list[bytes], reserved: int) -> bytes:
    """Mirror of compose_key() in tools/loader_multi.c.

    The reserved word packs eight 2-bit ranks; a stable sort on (rank, index)
    gives the shard order, then every 4-byte word is masked with a value derived
    from the same reserved word.
    """
    order = sorted(range(8), key=lambda i: ((reserved >> (2 * i)) & 3, i))
    key = b"".join(shards[i] for i in order)

    x = ((reserved + 1) * 0x9E3779B1) & 0xFFFFFFFF
    x ^= x >> 16
    x = (x * 0x85EBCA6B) & 0xFFFFFFFF
    x ^= x >> 13

    out = bytearray()
    for i in range(8):
        w = int.from_bytes(key[4 * i:4 * i + 4], "little")
        w ^= (x + i * 0x9E3779B1) & 0xFFFFFFFF
        out += w.to_bytes(4, "little")
    return bytes(out)


def build_header(version: int, reserved: int, nonce: bytes) -> bytes:
    # 4 magic | 1 version | 1 flags | 2 reserved | 12 nonce = 20 bytes, which is
    # also the GCM AAD.
    return b"LRTP" + bytes([version, 0]) + reserved.to_bytes(2, "little") + nonce


# ---------------------------------------------------------------------------
# encryption
# ---------------------------------------------------------------------------

def gcm_encrypt(gcm_bin: str, plain: bytes, key: bytes, nonce: bytes,
                aad: bytes) -> bytes:
    """Encrypt with the mbedtls helper so the ciphertext matches the loader.

    tools/gcm3.c takes `enc|dec <in> <out> <key32> <nonce12> <aad>`, appends the
    16-byte tag on encrypt, and is used here with the 20-byte payload header as
    AAD -- the same contract tools/loader_multi.c decodes.
    """
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        pin = os.path.join(tmp, "plain.bin")
        pout = os.path.join(tmp, "cipher.bin")
        pkey = os.path.join(tmp, "key.bin")
        pnonce = os.path.join(tmp, "nonce.bin")
        paad = os.path.join(tmp, "aad.bin")
        for path, blob in ((pin, plain), (pkey, key), (pnonce, nonce),
                           (paad, aad)):
            with open(path, "wb") as f:
                f.write(blob)
        proc = subprocess.run(
            [gcm_bin, "enc", pin, pout, pkey, pnonce, paad],
            capture_output=True, check=False,
        )
        if proc.returncode != 0:
            raise SystemExit(
                "gcm3 enc failed: %s"
                % proc.stderr.decode("utf-8", "replace")
            )
        with open(pout, "rb") as f:
            return f.read()


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--core", required=True)
    ap.add_argument("--tunnel", required=True)
    ap.add_argument("--stealth", required=True)
    ap.add_argument("--outdir", required=True)
    ap.add_argument("--gcm3", required=True)
    ap.add_argument("--zstd", required=True)
    args = ap.parse_args()

    sources = {
        "core": args.core,
        "tunnel": args.tunnel,
        "stealth": args.stealth,
    }
    for slot, path in sources.items():
        if not os.path.isfile(path):
            print("FATAL: %s library not found: %s" % (slot, path), file=sys.stderr)
            return 2

    os.makedirs(args.outdir, exist_ok=True)

    # One shard table for the build. Regenerated every run, never committed.
    shards = [secrets.token_bytes(4) for _ in range(8)]

    meta = {"slots": {}, "window_log": WINDOW_LOG, "level": LEVEL}
    for idx, slot in enumerate(SLOTS):
        with open(sources[slot], "rb") as f:
            raw = f.read()

        packed = compress(raw, args.zstd)
        reserved = secrets.randbits(16)
        nonce = secrets.token_bytes(12)
        header = build_header(2, reserved, nonce)
        key = compose_key(shards, reserved)

        body = gcm_encrypt(args.gcm3, packed, key, nonce, header)
        blob = header + body

        out = os.path.join(args.outdir, "m%d.bin" % idx)
        with open(out, "wb") as f:
            f.write(blob)

        meta["slots"][slot] = {
            "index": idx,
            "source_bytes": len(raw),
            "compressed_bytes": len(packed),
            "blob_bytes": len(blob),
            "reserved": reserved,
            "plain_sha256": hashlib.sha256(raw).hexdigest(),
            "blob_sha256": hashlib.sha256(blob).hexdigest(),
        }
        print("[m%d] %-7s %9d -> %9d bytes" % (idx, slot, len(raw), len(blob)))

    with open(os.path.join(args.outdir, "loader_key.h"), "w", encoding="ascii") as f:
        f.write("#ifndef LOADER_KEY_H\n")
        f.write("#define LOADER_KEY_H\n")
        f.write("/* Generated by tools/pack_modules.py -- do not edit. */\n")
        f.write("static const unsigned char g_key_shards[8][4] = {\n")
        for shard in shards:
            f.write("\t{ " + ", ".join("0x%02x" % b for b in shard) + " },\n")
        f.write("};\n")
        f.write("#endif /* LOADER_KEY_H */\n")

    # The reserved words are build secrets once the header is written; the
    # metadata keeps them only so verify_modules.py can re-check the round trip
    # in the same job.
    with open(os.path.join(args.outdir, "meta.json"), "w", encoding="ascii") as f:
        json.dump(meta, f, indent=2, sort_keys=True)

    total = sum(v["blob_bytes"] for v in meta["slots"].values())
    print("total payload: %d bytes across %d modules" % (total, len(SLOTS)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

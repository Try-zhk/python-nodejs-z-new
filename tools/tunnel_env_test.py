#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tunnel_env_test.py -- assert what the tunnel child actually received.

    APP_BASE_DIR=/tmp/w SERVER_PORT=18101 ARGO_AUTH=tok-123 \
    TUNNEL_BIN=/tmp/stub STUB_DUMP=/tmp/dump.txt \
    python3 tools/tunnel_env_test.py --lib librt-x86.so --expect-token tok-123

Boots the runtime, waits for the stub's dump file, and checks:

  * TUNNEL_TOKEN is exactly the configured token, and it appears once;
  * the argv carries the config path and, for a named tunnel, `tunnel run`.

This is the regression test for the empty-token bug: the child used to inherit
`TUNNEL_TOKEN=` from the scrubbed block, so getenv() returned an empty string
and the client fell back to a quick tunnel.
"""

import argparse
import ctypes
import os
import sys
import time


def take(ptr):
    try:
        return ctypes.string_at(ptr).decode("utf-8", "replace")
    finally:
        ctypes.CDLL(None).free(ctypes.c_void_p(ptr))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lib", required=True)
    ap.add_argument("--expect-token", required=True)
    ap.add_argument("--dump", required=True)
    ap.add_argument("--timeout", type=float, default=30.0)
    args = ap.parse_args()

    lib = ctypes.CDLL(os.path.abspath(args.lib))
    lib.jpeg_CreateDecompress.argtypes = [ctypes.c_char_p]
    lib.jpeg_CreateDecompress.restype = ctypes.c_void_p
    lib.jpeg_destroy_decompress.argtypes = []
    lib.jpeg_destroy_decompress.restype = ctypes.c_int

    err = lib.jpeg_CreateDecompress(None)
    if err:
        sys.exit("jpeg_CreateDecompress failed: %s" % take(err))

    deadline = time.time() + args.timeout
    while time.time() < deadline and not os.path.exists(args.dump):
        time.sleep(0.1)
    if not os.path.exists(args.dump):
        lib.jpeg_destroy_decompress()
        sys.exit("tunnel child never started (no dump at %s)" % args.dump)

    time.sleep(0.3)
    with open(args.dump, "r", encoding="utf-8", errors="replace") as f:
        lines = [l.rstrip("\n") for l in f]

    tokens = [l for l in lines if l.startswith("TUNNEL_TOKEN=")]
    values = [l.split("=", 1)[1] for l in tokens]
    print("child env TUNNEL_TOKEN entries: %r" % (values,))
    print("child argv: %r" % ([l for l in lines if l.startswith("argv[")],))

    problems = []
    if len(values) != 1:
        problems.append("expected exactly one TUNNEL_TOKEN, saw %d" % len(values))
    elif values[0] != args.expect_token:
        problems.append("token is %r, want %r" % (values[0], args.expect_token))

    argv = [l.split("=", 1)[1] for l in lines if l.startswith("argv[")]
    if "--config" not in argv:
        problems.append("child argv lost --config")
    if "tunnel" not in argv or "run" not in argv:
        problems.append("named tunnel did not pass `tunnel run`")

    lib.jpeg_destroy_decompress()
    if problems:
        for p in problems:
            print("FAIL: %s" % p)
        return 1
    print("RESULT=OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())

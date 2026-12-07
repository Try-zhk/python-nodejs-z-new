"""What is actually readable on disk after a real boot?

This is the check that matters for "someone opens the panel file manager". It
boots the built core in a scratch directory, lets it write its state files, and
then reads every one of them looking for the secrets that used to be there in
the clear.

Run: python3 tools/check_disk_secrets.py build/check-core.dll
"""
import ctypes
import os
import shutil
import socket
import sys
import tempfile
import time

LIB = sys.argv[1] if len(sys.argv) > 1 else "build/check-core.dll"
PORT = int(os.environ.get("DISK_PORT", "38481"))

fails = []


def check(name, cond, detail=""):
    if cond:
        print("PASS  %-44s %s" % (name, detail))
    else:
        print("FAIL  %-44s %s" % (name, detail))
        fails.append(name)


def main():
    work = tempfile.mkdtemp(prefix="diskcheck-")
    try:
        lib = ctypes.CDLL(os.path.abspath(LIB))
        lib.rt0.argtypes = [ctypes.c_char_p]
        lib.rt0.restype = ctypes.c_char_p
        lib.rt1.argtypes = []
        lib.rt1.restype = ctypes.c_int
        lib.rt2.argtypes = []
        lib.rt2.restype = ctypes.c_char_p

        os.environ["SERVER_PORT"] = str(PORT)
        os.environ["APP_BASE_DIR"] = work
        os.environ["LINK_MODE"] = "off"
        os.environ["NOTIFY_ON"] = "0"
        os.environ["EXPORT_FILE"] = "1"
        os.environ["EXPORT_TTL"] = "600"
        os.environ["KSRT_STEALTH"] = "0"

        if lib.rt0(None):
            print("FATAL: rt0 failed")
            return 1
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", PORT), timeout=1).close()
                break
            except OSError:
                time.sleep(0.25)

        # Give the subscription writer a reason to produce a file.
        try:
            s = socket.create_connection(("127.0.0.1", PORT), timeout=3)
            s.sendall(b"GET /zhkarc HTTP/1.1\r\nHost: example.com\r\n"
                      b"Connection: close\r\n\r\n")
            s.recv(65536)
            s.close()
        except OSError:
            pass
        time.sleep(1.0)

        # The diag JSON carries the values that must NOT appear on disk.
        info = {}
        raw = lib.rt2()
        if raw:
            import json
            try:
                info = json.loads(raw.decode("utf-8", "replace"))
            except ValueError:
                pass

        # Walk the work directory.
        found = []
        for root, _dirs, files in os.walk(work):
            for name in files:
                found.append(os.path.join(root, name))

        print("files written under the runtime directory:")
        for f in sorted(found):
            rel = os.path.relpath(f, work)
            print("  %-28s %6d bytes" % (rel, os.path.getsize(f)))
        print()

        # Nothing may contain these in the clear.
        secrets = {
            "PEM private key": b"-----BEGIN EC PRIVATE KEY-----",
            "PEM certificate": b"-----BEGIN CERTIFICATE-----",
            "reality privateKey field": b'"privateKey"',
            "uuid (from rt2)": (info.get("uuid") or "").encode(),
            "short id": (info.get("short_id") or "").encode(),
        }

        for label, needle in secrets.items():
            if not needle:
                continue
            hits = []
            for f in found:
                try:
                    data = open(f, "rb").read()
                except OSError:
                    continue
                if needle in data:
                    hits.append(os.path.relpath(f, work))
            check("no %s on disk" % label, not hits, ", ".join(hits) or "clean")

        # The subscription file, if present, must be sealed.
        subs = [f for f in found if f.endswith(".tmp") or "session" in f]
        for f in subs:
            data = open(f, "rb").read()
            rel = os.path.relpath(f, work)
            check("subscription %s is sealed" % rel,
                  data.startswith(b"enc:v2:"),
                  data[:8].decode("latin-1", "replace"))

        # And every state file must carry the seal prefix.
        #
        # .c3 is the engine's own cache: a bbolt database sing-box opens and
        # writes directly, holding resolved names and addresses. It cannot be
        # sealed without breaking the engine, and it holds no credential -- so
        # it is excluded here and noted rather than counted as a failure.
        states = [f for f in found if os.path.basename(f).startswith(".c")]
        check("state files exist", len(states) >= 4, "%d files" % len(states))
        unsealed = []
        for f in states:
            base = os.path.basename(f)
            if base == ".c3":
                continue  # engine cache, see above
            data = open(f, "rb").read()
            if not data.startswith((b"enc:v1:", b"enc:v2:")):
                unsealed.append(os.path.relpath(f, work))
        check("every credential file is sealed", not unsealed,
              ", ".join(unsealed) or "all sealed except .c3 (engine cache)")

        lib.rt1()
    finally:
        shutil.rmtree(work, ignore_errors=True)

    print("\n%d failed" % len(fails))
    return 0 if not fails else 1


sys.exit(main())

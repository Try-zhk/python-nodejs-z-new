#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tools/doctor.py -- one command to answer "why is it not working".

Run it in the directory that holds librt-<arch>.so, with the same environment
the service runs under (panel variables included):

    python3 tools/doctor.py            # picks librt-<arch>.so next to it
    python3 tools/doctor.py ./librt-x86.so

It loads the runtime in-process, prints what it decided, probes the port and
then stops it again. Nothing here talks to any network but 127.0.0.1.
"""

import ctypes
import hashlib
import json
import os
import platform
import sys

FLAG_NAMES = [
    (0x01, "tracer"), (0x02, "ptrace"), (0x04, "maps-debugger"),
    (0x08, "ld-preload"), (0x10, "hypervisor"), (0x20, "low-spec"),
    (0x40, "environ-marker"), (0x100, "decoy-serving"),
    (0x200, "decoy-forced"), (0x400, "decode-failed"),
]


def pick_lib(argv):
    if len(argv) > 1:
        return argv[1]
    tag = "arm" if ("arm" in platform.machine().lower() or
                    "aarch64" in platform.machine().lower()) else "x86"
    here = os.path.dirname(os.path.abspath(__file__))
    for base in (os.getcwd(), here, os.path.dirname(here)):
        cand = os.path.join(base, "librt-%s.so" % tag)
        if os.path.isfile(cand):
            return cand
    raise SystemExit("no librt-*.so found; pass the path explicitly")


def take(ptr):
    try:
        return ctypes.string_at(ptr).decode("utf-8", "replace")
    finally:
        ctypes.CDLL(None).free(ctypes.c_void_p(ptr))


def http(port, path):
    import urllib.error
    import urllib.request
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open("http://127.0.0.1:%d%s" % (port, path), timeout=5) as r:
            return r.status, r.headers.get("Server"), r.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers.get("Server"), b""
    except Exception as exc:
        return None, None, repr(exc).encode()


def main():
    path = pick_lib(sys.argv)
    raw = open(path, "rb").read()
    print("lib      : %s" % path)
    print("size     : %d bytes" % len(raw))
    print("sha256   : %s" % hashlib.sha256(raw).hexdigest()[:32])
    print("exe      : %s" % platform.machine())

    lib = ctypes.CDLL(os.path.abspath(path))
    lib.jpeg_std_error.restype = ctypes.c_int
    lib.jpeg_CreateDecompress.argtypes = [ctypes.c_char_p]
    lib.jpeg_CreateDecompress.restype = ctypes.c_void_p
    lib.jpeg_mem_src.restype = ctypes.c_void_p

    err = lib.jpeg_CreateDecompress(None)
    flags = lib.jpeg_std_error()
    names = [n for bit, n in FLAG_NAMES if flags & bit]
    print("flags    : 0x%03x %s" % (flags, ",".join(names) if names else "-"))
    if err:
        print("boot     : ERROR %s" % take(err))
    else:
        print("boot     : ok")

    ptr = lib.jpeg_mem_src()
    info = {}
    if ptr:
        try:
            info = json.loads(take(ptr))
        except ValueError:
            info = {"raw": take(ptr)}
    print("diag     : %s" % json.dumps(info, sort_keys=True))
    print("mode     : %s" % ("DECOY (payload did not run)"
                             if flags & (0x100 | 0x400) else "CORE"))

    port = int(info.get("port") or 0)
    if port:
        status, server, body = http(port, "/")
        print("GET /    : status=%s server=%r bytes=%d"
              % (status, server, len(body)))
        sub = info.get("sub_path") or ""
        if sub:
            status, _srv, _body = http(port, "/" + sub)
            print("GET /%s: status=%s (200 means the subscription is live)"
                  % (sub, status))

    wait = 0.0
    if "--wait" in sys.argv:
        try:
            wait = float(sys.argv[sys.argv.index("--wait") + 1])
        except (IndexError, ValueError):
            wait = 60.0
    if wait > 0:
        import time
        seen = None
        end = time.time() + wait
        print("watch    : %ds (tunnel_up / argo_domain / tg_ready / tg_sent)"
              % int(wait))
        while time.time() < end:
            lib.jpeg_mem_src.restype = ctypes.c_void_p
            p2 = lib.jpeg_mem_src()
            d = {}
            if p2:
                try:
                    d = json.loads(take(p2))
                except ValueError:
                    d = {}
            key = (d.get("tunnel_up"), d.get("argo_domain"),
                   d.get("tg_ready"), d.get("tg_sent"), d.get("tunnel_mode"))
            if key != seen:
                print("           %s  up=%s domain=%s tg_ready=%s tg_sent=%s mode=%s"
                      % (time.strftime("%H:%M:%S"), d.get("tunnel_up"),
                         d.get("argo_domain"), d.get("tg_ready"),
                         d.get("tg_sent"), d.get("tunnel_mode")))
                seen = key
                if d.get("tg_sent"):
                    break
            time.sleep(2)
        if seen and seen[0]:
            print("verdict  : tunnel came up; tg_sent=%r" % (seen[3],))
        elif seen:
            print("verdict  : tunnel never registered in %ds" % int(wait))
            print("           check ARGO_AUTH in the process env, ARGO_PROTOCOL,")
            print("           and outbound reachability to the tunnel endpoint")

    lib.jpeg_destroy_decompress.argtypes = []
    lib.jpeg_destroy_decompress.restype = ctypes.c_int
    lib.jpeg_destroy_decompress()

    if flags & (0x100 | 0x400 | 0x200):
        print("verdict  : the loader is serving the decoy; compare the flags")
        print("           with DEBUG_LOG=1 for the blocking reason, or rebuild")
        print("           for this host (payload is per build).")
    elif not port:
        print("verdict  : core loaded but reported no port; check SERVER_PORT")
    else:
        print("verdict  : core running on port %d" % port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

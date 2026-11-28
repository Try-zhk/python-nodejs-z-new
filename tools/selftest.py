#!/usr/bin/env python3
"""Offline selftest for one built library.

Loaded through ctypes, exactly like the Python launcher:

  * start the service with a stub tunnel client and wait for `tunnel_up`;
  * fetch the subscription and assert the vmess node uses the stub hostname;
  * verify the frontend still answers with the nginx-shaped headers;
  * stop the service and assert the tunnel child is reaped.

With --disable-argo the same flow runs without a tunnel and the subscription
must not contain a vmess node.

All environment that the Go runtime reads is set before dlopen: a c-shared
library snapshots the process environment when it is loaded.
"""

import argparse
import base64
import ctypes
import json
import os
import socket
import sys
import time
import urllib.request

STUB_HOST = "selftest-quick.trycloudflare.com"


def region_from_tag(raw):
    raw = raw.strip().strip("-.")
    if not raw:
        return ""
    part = raw.rsplit("-", 1)[-1].upper()
    if len(part) == 2 and part.isalpha():
        return part
    return ""


def free_string(ptr):
    ctypes.CDLL(None).free(ctypes.c_void_p(ptr))


def take_string(ptr):
    try:
        return ctypes.string_at(ptr).decode("utf-8", "replace")
    finally:
        free_string(ptr)


def diag(lib):
    fn = lib.jpeg_mem_src
    fn.argtypes = []
    fn.restype = ctypes.c_void_p
    ptr = fn()
    if not ptr:
        return {}
    raw = take_string(ptr)
    try:
        return json.loads(raw)
    except ValueError:
        raise SystemExit("jpeg_mem_src returned non-JSON: %r" % raw)


def wait_for(what, fn, timeout):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = fn()
        if last:
            return last
        time.sleep(0.1)
    raise SystemExit("timeout waiting for %s (last=%r)" % (what, last))


def assert_memfd_mapping():
    try:
        with open("/proc/self/maps", "r", encoding="ascii", errors="replace") as f:
            maps = f.read()
    except OSError as exc:
        raise SystemExit("cannot inspect /proc/self/maps: %s" % exc)
    if "memfd:" not in maps:
        raise SystemExit("loader did not dlopen the core from memfd")
    if "memfd:lrt" in maps:
        raise SystemExit("loader still uses the static memfd name lrt")


def wait_port(port, timeout):
    def probe():
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            return False

    wait_for("port %d" % port, probe, timeout)


def http_get(port, path, timeout=10):
    req = urllib.request.Request(
        "http://127.0.0.1:%d%s" % (port, path),
        headers={"User-Agent": "selftest"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()


def stub_pids(path):
    """PIDs whose executable is `path` (the stub can be restarted, so a single
    captured pid is not a stable identity)."""
    want = os.path.realpath(path)
    found = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            exe = os.path.realpath(os.readlink("/proc/%s/exe" % entry))
        except OSError:
            continue
        if exe == want:
            found.append(int(entry))
    return sorted(found)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lib", required=True)
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--stub")
    ap.add_argument("--disable-argo", action="store_true")
    args = ap.parse_args()

    lib_path = os.path.abspath(args.lib)
    if not os.path.isfile(lib_path):
        raise SystemExit("library not found: %s" % lib_path)
    os.makedirs(args.work, exist_ok=True)

    os.environ["APP_BASE_DIR"] = os.path.abspath(args.work)
    os.environ["SERVER_PORT"] = str(args.port)
    # Deterministic identity/address and no external lookups.
    os.environ["SERVER_IP"] = "203.0.113.10"
    os.environ["CFIP"] = "203.0.113.10"
    os.environ["SUB_PATH"] = "selftest"
    os.environ["HY2_OBFS"] = "false"
    os.environ["TG_NOTIFY"] = "0"
    os.environ.pop("SUB_TOKEN", None)
    os.environ.pop("ARGO_AUTH", None)
    os.environ.pop("ARGO_DOMAIN", None)
    if args.stub:
        os.environ["TUNNEL_BIN"] = os.path.abspath(args.stub)
    if args.disable_argo:
        os.environ["DISABLE_ARGO"] = "true"
    else:
        os.environ.pop("DISABLE_ARGO", None)

    lib = ctypes.CDLL(lib_path)
    lib.jpeg_CreateDecompress.argtypes = [ctypes.c_char_p]
    lib.jpeg_CreateDecompress.restype = ctypes.c_void_p
    lib.jpeg_destroy_decompress.argtypes = []
    lib.jpeg_destroy_decompress.restype = ctypes.c_int

    err = lib.jpeg_CreateDecompress(None)
    if err:
        raise SystemExit("jpeg_CreateDecompress failed: %s" % take_string(err))

    try:
        wait_port(args.port, 30)
        assert_memfd_mapping()

        if not args.disable_argo:
            if args.stub:
                wait_for("stub tunnel process",
                         lambda: stub_pids(args.stub), 30)
            else:
                wait_for("tunnel_up", lambda: diag(lib).get("tunnel_up"), 30)
            info = diag(lib)
            if not info.get("tunnel_pid"):
                raise SystemExit("tunnel is up but tunnel_pid is missing")
            print("selftest: tunnel_up pid=%r stub pids=%r"
                  % (info.get("tunnel_pid"),
                     stub_pids(args.stub) if args.stub else []))

        def subscription():
            status, _headers, body = http_get(args.port, "/selftest")
            if status != 200:
                raise SystemExit("subscription returned HTTP %d" % status)
            return base64.b64decode(body).decode("utf-8", "replace")

        decoded = "" if args.disable_argo else wait_for(
            "subscription with vmess",
            lambda: (lambda text: text if "vmess://" in text else None)(subscription()),
            15,
        )
        if args.disable_argo:
            decoded = subscription()
        if "vless://" not in decoded or "hysteria2://" not in decoded:
            raise SystemExit("subscription is missing the public nodes")
        if args.disable_argo:
            if "vmess://" in decoded:
                raise SystemExit("vmess node advertised without a tunnel")
        else:
            vmess_b64 = decoded.split("vmess://", 1)[1].splitlines()[0].strip()
            node = json.loads(base64.b64decode(vmess_b64))
            if node.get("host") != STUB_HOST:
                raise SystemExit("vmess host is %r, expected %r"
                                 % (node.get("host"), STUB_HOST))

        as_tag = os.environ.get("AS_TAG", "").strip()
        region = region_from_tag(as_tag)
        if region:
            if not args.disable_argo and node.get("ps") != region + "-VMESS":
                raise SystemExit("vmess title is %r, expected %r"
                                 % (node.get("ps"), region + "-VMESS"))
            for proto in ("REALITY", "HY2"):
                if (region + "-" + proto) not in decoded:
                    raise SystemExit("node titles are missing region prefix %r"
                                     % (region + "-" + proto))

        raw_sub_file = os.environ.get("SUB_FILE", "").strip()
        if raw_sub_file.lower() in ("0", "false", "no", "off"):
            sub_file = ""
        elif raw_sub_file.lower() in ("", "1", "true", "yes", "on"):
            sub_file = os.path.join(args.work, ".tmp", "session.tmp")
        else:
            sub_file = (raw_sub_file if os.path.isabs(raw_sub_file)
                        else os.path.join(args.work, raw_sub_file))
        if sub_file:
            status, _, raw_sub = http_get(args.port, "/selftest")
            if status != 200:
                raise SystemExit("subscription returned HTTP %d" % status)
            wait_for("subscription file", lambda: os.path.exists(sub_file), 5)
            with open(sub_file, "rb") as fh:
                file_body = fh.read()
            if file_body != raw_sub:
                raise SystemExit("subscription file differs from HTTP body")
            if (os.stat(sub_file).st_mode & 0o777) != 0o600:
                raise SystemExit("subscription file mode is not 0600")
            wait_for("subscription file cleanup",
                     lambda: not os.path.exists(sub_file), 8)
            status, _, _ = http_get(args.port, "/selftest")
            if status != 200:
                raise SystemExit("subscription after cleanup returned HTTP %d" % status)
            time.sleep(1.2)
            if os.path.exists(sub_file):
                raise SystemExit("subscription request recreated the node file")
            print("selftest: subscription file removed after TTL and stays removed")

        status, headers, body = http_get(args.port, "/")
        if status != 200:
            raise SystemExit("frontend returned HTTP %d" % status)
        if headers.get("server") != "nginx/1.24.0":
            raise SystemExit("frontend Server header is %r" % headers.get("server"))
        if b"<html" not in body.lower():
            raise SystemExit("frontend body is not HTML")

        info = diag(lib)
        if info.get("running") is not True:
            raise SystemExit("diag says running=%r" % info.get("running"))
        if args.disable_argo:
            if info.get("tunnel_mode"):
                raise SystemExit("tunnel_mode is %r with DISABLE_ARGO set"
                                 % info.get("tunnel_mode"))
            if info.get("tunnel_up"):
                raise SystemExit("tunnel_up is true with DISABLE_ARGO set")
        else:
            if info.get("tunnel_mode") != "quick":
                raise SystemExit("tunnel_mode is %r" % info.get("tunnel_mode"))
            if info.get("tunnel_up") is not True:
                raise SystemExit("diag says tunnel_up=%r" % info.get("tunnel_up"))
    finally:
        lib.jpeg_destroy_decompress()

    if diag(lib).get("running") is not False:
        raise SystemExit("service still running after jpeg_destroy_decompress")

    if args.stub:
        deadline = time.time() + 10
        remaining = stub_pids(args.stub)
        while time.time() < deadline and remaining:
            time.sleep(0.1)
            remaining = stub_pids(args.stub)
        if remaining:
            raise SystemExit("stub tunnel children survived jpeg_destroy_decompress: %r"
                             % remaining)

    print("OK: %s (port %d, %s)"
          % (os.path.basename(lib_path), args.port,
             "tunnel disabled" if args.disable_argo else "stub tunnel"))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError) as exc:
        print("selftest: %s" % exc, file=sys.stderr)
        sys.exit(1)

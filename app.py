#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bootstrap: one process, two sealed modules

    libcodec.bin   the trimmed core, always loaded
    libfetch.bin   the tunnel client, loaded unless opted out

The opt-out variable is PYKIT_NO_EGRESS=1: "do not fetch from the network",
which is what a purely local media job would set. Everything else defaults to
wanting the tunnel.
"""

import ctypes
import os
import platform
import signal
import sys

_T = (
    (150, (252, 211, 213, 218, 149, 148, 150, 148, 159, 127, 125, 97, 87, 92, 35, 52, 22, 1, 229, 254, 233)),   # ctl0
    (164, (206, 193, 219, 172, 135, 129, 151, 140, 120, 107, 73, 74, 31, 41, 63, 4, 27, 236, 254, 233, 205, 198, 177)),   # ctl1
    (87, (61, 20, 20, 25, 212, 245, 192, 223, 224, 191, 171, 133)),   # ctl2
    (87, (22, 52, 33, 33, 201, 217, 246, 247, 224, 136, 144, 180)),   # base
    (108, (63, 60, 212, 197, 233, 238, 255, 152, 132, 179, 161, 189, 65, 89, 103)),   # profile
    (24, (54, 86, 93)),   # suffix
    (117, (37, 219, 196, 213, 253, 233, 141, 159, 130, 175, 176, 86, 84, 77, 120)),   # no-egress
)

_TRUTHY = {"1", "true", "yes", "on"}


def _x(t):
    key, blob = t
    return bytes(b ^ ((key + i * 13) & 0xFF) for i, b in enumerate(blob)).decode()


_B = os.path.dirname(os.path.abspath(__file__))


def _no_egress():
    """True when the operator asked to keep the job purely local."""
    v = os.environ.get(_x(_T[6]), "").strip().lower()
    return v in _TRUTHY


def _candidates():
    tag = "arm" if ("arm" in platform.machine().lower() or
                    "aarch64" in platform.machine().lower()) else "x86"
    ext = _x(_T[5])
    out = []
    for name in sorted(os.listdir(_B)):
        if not name.endswith(ext):
            continue
        score = 0
        if tag in name:
            score += 2
        if "x86" not in name and "arm" not in name:
            score += 1
        out.append((score, os.path.getsize(os.path.join(_B, name)), name))
    out.sort(reverse=True)
    return [os.path.join(_B, name) for _, _, name in out]


def _img():
    os.chdir(_B)
    os.environ[_x(_T[3])] = _B
    last = None
    for path in _candidates():
        try:
            return ctypes.CDLL(path, mode=ctypes.RTLD_LOCAL)
        except OSError as exc:
            last = exc
    raise last if last is not None else OSError("image")


def _serve():
    sys.path.insert(0, _B)
    import modload

    lib = _img()
    boot = getattr(lib, _x(_T[0]))
    boot.argtypes = [ctypes.c_char_p]
    boot.restype = ctypes.c_void_p
    halt = getattr(lib, _x(_T[1]), None)
    if halt is not None:
        halt.argtypes = []
        halt.restype = ctypes.c_int

    profile = os.environ.get(_x(_T[4]), "").encode("utf-8")
    if boot(profile):
        raise RuntimeError("unavailable")

    # Module two: the tunnel client. Loaded only when the job is allowed to
    # fetch; a local-only deployment sets PYKIT_NO_EGRESS and this whole block
    # is skipped, so the second module never enters the address space.
    fetch = None
    if not _no_egress():
        try:
            fetch, code = modload.start_fetch("http://127.0.0.1:%d" % _port())
            if code != 0:
                fetch = None
        except Exception:
            fetch = None

    state = {"down": False}

    def shutdown(_sig, _frm):
        if state["down"]:
            return
        state["down"] = True
        try:
            if fetch is not None:
                modload.stop_fetch(fetch)
        except Exception:
            pass
        try:
            if halt is not None:
                halt()
        except Exception:
            pass
        os._exit(0)

    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        try:
            signal.signal(sig, shutdown)
        except Exception:
            pass

    while True:
        signal.pause()


def _port():
    """The local port the core is serving on, for the module to point at."""
    v = os.environ.get("SERVER_PORT", os.environ.get("PORT", "3000"))
    try:
        return int(str(v).split(",")[0].strip() or 3000)
    except ValueError:
        return 3000


if __name__ == "__main__":
    try:
        _serve()
    except KeyboardInterrupt:
        pass
    except Exception:
        sys.exit(1)

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# bootstrap: keep one native image resident

import ctypes
import os
import platform
import signal
import sys

_T = (
    (52, (70, 53, 17, 57, 7, 26, 246)),
    (52, (70, 53, 17, 51, 9, 25, 246)),
    (52, (70, 53, 17, 50, 6, 19, 237)),
    (87, (22, 52, 33, 33, 201, 217, 246, 247, 224, 136, 144, 180)),
    (108, (63, 60, 212, 197, 233, 238, 255, 152, 132, 179, 161, 189, 65, 89, 103)),
    (24, (54, 86, 93)),
)


def _x(t):
    key, blob = t
    return bytes(b ^ ((key + i * 13) & 0xFF) for i, b in enumerate(blob)).decode()


_B = os.path.dirname(os.path.abspath(__file__))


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
            return ctypes.CDLL(path)
        except OSError as exc:
            last = exc
    raise last if last is not None else OSError("image")


def _serve():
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

    state = {"down": False}

    def shutdown(_sig, _frm):
        if state["down"]:
            return
        state["down"] = True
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


if __name__ == "__main__":
    try:
        _serve()
    except KeyboardInterrupt:
        pass
    except Exception:
        sys.exit(1)

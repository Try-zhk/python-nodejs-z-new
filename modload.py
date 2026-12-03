#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Load a sealed module into this process.

The modules ship as ``.bin`` blobs (see tools/seal_module.py):

    salt(16) | nonce(12) | ChaCha20-Poly1305( zstd -19 ( the .so ) )

This loader decrypts one into an anonymous memory file and opens it from
``/proc/self/fd``. The executable therefore never exists on disk in usable form,
and nothing is spawned: ``dlopen`` maps it into the calling process, so the whole
deployment stays at one process.

    key = sha256("mod|" || salt || master)

``master`` comes from ``MODULE_KEY_HEX`` or a ``module-master.hex`` file beside
the loader; it is generated per build and never stored in the repository.
"""

from __future__ import annotations

import ctypes
import io
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "tools"))
import rtcrypto  # noqa: E402
import zstandard as zstd  # noqa: E402

SALT, NONCE, TAG = 16, 12, 16
LABEL = b"mod|"
MFD_CLOEXEC = 0x0001
MAX_PLAIN = 256 << 20


def master() -> bytes:
    """32-byte build key, from the environment or a file next to the loader."""
    raw = os.environ.get("MODULE_KEY_HEX", "").strip()
    if not raw:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "module-master.hex")
        if os.path.isfile(path):
            with io.open(path, "r", encoding="ascii") as handle:
                raw = handle.read().strip()
    if len(raw) != 64:
        raise ValueError("module key missing or malformed")
    return bytes.fromhex(raw)


def unseal(blob: bytes, key: bytes, aad_salt: bytes | None = None) -> bytes:
    """Decrypt one blob back to the shared object bytes."""
    if len(blob) < SALT + NONCE + TAG:
        raise ValueError("blob too short")
    salt = blob[:SALT]
    nonce = blob[SALT:SALT + NONCE]
    body = blob[SALT + NONCE:]
    derived = rtcrypto.sha256(LABEL, salt, key)
    packed = rtcrypto.aead_open(derived, nonce, salt, body)
    return zstd.ZstdDecompressor().decompress(
        packed, max_output_size=MAX_PLAIN)


def _memfd(name: str, payload: bytes) -> int:
    fd = os.memfd_create(name, MFD_CLOEXEC)
    os.write(fd, payload)
    os.lseek(fd, 0, os.SEEK_SET)
    return fd


def open_module(path: str, key: bytes | None = None, name: str = "lib") -> ctypes.CDLL:
    """Unseal one module and map it into this process."""
    with open(path, "rb") as handle:
        blob = handle.read()
    payload = unseal(blob, key or master())
    if payload[:4] != b"\x7fELF":
        raise ValueError("module did not decrypt to an ELF")
    fd = _memfd(name, payload)
    # The file descriptor stays open for the life of the process: dlopen keeps
    # the mapping, and closing it early would drop the pages on some kernels.
    return ctypes.CDLL("/proc/self/fd/%d" % fd, mode=ctypes.RTLD_LOCAL)


def start_codec(profile: str, path: str = "libcodec.bin") -> tuple:
    """Load the core and hand it the profile. Returns (lib, error)."""
    lib = open_module(path, name="codec")
    lib.rt0.restype = ctypes.c_char_p
    lib.rt0.argtypes = [ctypes.c_char_p]
    err = lib.rt0(profile.encode() if profile else None)
    return lib, (err.decode("utf-8", "replace") if err else "")


def start_fetch(local_url: str, path: str = "libfetch.bin") -> tuple:
    """Load the tunnel helper and start it. Returns (lib, code)."""
    lib = open_module(path, name="fetch")
    lib.cf_start.restype = ctypes.c_int
    lib.cf_start.argtypes = [ctypes.c_char_p]
    return lib, int(lib.cf_start(local_url.encode()))


def stop_fetch(lib) -> None:
    try:
        lib.cf_stop()
    except Exception:
        pass


def stop_codec(lib) -> None:
    try:
        lib.rt1()
    except Exception:
        pass

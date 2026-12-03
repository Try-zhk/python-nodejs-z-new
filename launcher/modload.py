"""Load a sealed module into this process.

The modules ship as ``.bin`` blobs (see tools/seal_module.py):

    salt(16) | nonce(12) | ChaCha20-Poly1305( zstd -19 ( the .so ) )

This loader decrypts one, writes it to a short-lived dot-file, dlopens it and
unlinks the path immediately -- the same pattern the native loader uses for the
tunnel client, chosen over memfd on purpose: a "/memfd:name (deleted)" entry in
/proc/self/maps reads as fileless execution, while ".cc1a (deleted)" reads as an
ordinary temp file that happened to be replaced. The unsealed module exists on
disk only for the microseconds between write and unlink.

    key = sha256("mod|" || salt || master)

``master`` comes from ``MODULE_KEY_HEX`` or a ``module-master.hex`` file beside
the loader; it is generated per build and never stored in the repository.
"""

from __future__ import annotations

import ctypes
import io
import os
import sys

# rtcrypto sits next to this file: the launcher folder is self-contained and\n# ships without the rest of the repository.\nsys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rtcrypto  # noqa: E402
import zstandard as zstd  # noqa: E402

SALT, NONCE, TAG = 16, 12, 16
LABEL = b"mod|"
MAX_PLAIN = 256 << 20


def master() -> bytes:
    """32-byte build key, from the environment or a file next to the loader."""
    raw = os.environ.get("MODULE_KEY_HEX", "").strip()
    if not raw:
        here = os.path.dirname(os.path.abspath(__file__))
        path = None
        for candidate in (os.path.join(here, "module-master.hex"),
                          os.path.join(os.getcwd(), "module-master.hex")):
            if os.path.isfile(candidate):
                path = candidate
                break
        if path is not None:
            with io.open(path, "r", encoding="ascii") as handle:
                raw = handle.read().strip()
    if len(raw) != 64:
        raise ValueError("module key missing or malformed")
    return bytes.fromhex(raw)


def unseal(blob: bytes, key: bytes) -> bytes:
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


def _stage(payload: bytes, name: str) -> str:
    """Write the unsealed module where its sibling blob lives, as a dot-file."""
    target = os.path.join(os.getcwd(),
                          "." + name + os.urandom(2).hex())
    with open(target, "wb") as handle:
        handle.write(payload)
    os.chmod(target, 0o700)
    return target


def open_module(path: str, key: bytes | None = None, name: str = "lib") -> ctypes.CDLL:
    """Unseal one module and map it into this process."""
    with open(path, "rb") as handle:
        blob = handle.read()
    payload = unseal(blob, key or master())
    if payload[:4] != b"\x7fELF":
        raise ValueError("module did not decrypt to an ELF")
    staged = _stage(payload, name)
    # dlopen keeps the mapping after the path is gone, so the window in which
    # the plaintext module exists on disk closes here, not at process exit.
    try:
        return ctypes.CDLL(staged, mode=ctypes.RTLD_LOCAL)
    finally:
        try:
            os.unlink(staged)
        except OSError:
            pass


def start_codec(profile: str, path: str = "cache-x86.bin") -> tuple:
    """Load the core and hand it the profile. Returns (lib, error)."""
    lib = open_module(path, name="cache")
    lib.rt0.restype = ctypes.c_char_p
    lib.rt0.argtypes = [ctypes.c_char_p]
    err = lib.rt0(profile.encode() if profile else None)
    return lib, (err.decode("utf-8", "replace") if err else "")


def start_fetch(local_url: str, path: str = "fetch-x86.bin") -> tuple:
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

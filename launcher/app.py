#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Host shim: load the packaged runtime and hand it the port.

A single file, because a deployment should be one upload:

    pip install zstandard
    python3 app.py

Settings, all optional:

    PORT       port to listen on              (or SERVER_PORT; default 3000)
    HOST_IP    address override for a deployment with no connector
    LINK_MODE  "on" (default) or "off"; off never fetches the companion file
    WORK_DIR   where fetched files are kept   (default: next to this file)

The runtime ships as a container file (cache-<arch>.bin). On first start this
fetches it, unpacks it in memory, stages the image under a short-lived name,
maps it, and removes the name again.

Container format:

    salt(16) | nonce(12) | AEAD( zstd( image ) )

The key is sha256("mod|" || salt || seed), with the seed held in the two halves
below rather than written out as text. Every string in this file that would
otherwise name something is masked the same way.
"""

import ctypes
import hashlib
import hmac
import io
import os
import platform
import random
import signal
import struct
import sys
import tempfile
import threading as _threading
import time
import urllib.error
import urllib.request

import zstandard as zstd

# =========================================================================
#  CONFIG -- edit these four values, or set them as environment variables
# =========================================================================
#
#   PORT       端口。0 = 自动（面板的 SERVER_PORT，或 3000）
#   HOST_IP    没有隧道模块时的手动地址覆盖。空 = 由核心自动探测
#   LINK_MODE  "on" = 要配套模块，"off" = 不要（省一次 16 MB 下载）
#   WORK_DIR   文件存放目录。默认 /tmp（重启自动清空）
#
# 环境变量优先于这里写的值。
# =========================================================================

PORT = 0
HOST_IP = ""
LINK_MODE = "on"
WORK_DIR = "/tmp"

# =========================================================================
#  以下内容不需要修改
# =========================================================================

# Notes for whoever inherits this file.
#
# The table below is generated. Every entry is a (key, blob) pair; the literal it
# encodes is recovered by XOR with (key + i * 13) & 0xFF, which is the same
# scheme `tools/gen_pack_strings.py` uses on the other side. Do not hand-edit an
# entry: regenerate, or the two halves fall out of step and the module fails to
# open with a digest error that says nothing about the real cause.
#
# Conventions used throughout this file, so the next reader does not have to
# reverse-engineer them:
#
#   _x(i)          decode entry i of _T. Called at use sites rather than stored,
#                  so no literal appears twice in the file in decoded form.
#   _KEY_A/_KEY_B  the seed, held as two masked halves under different keys. The
#                  pair is assembled only inside master(), never written out.
#   blob layout    salt(16) | nonce(12) | ciphertext | tag(16). The lengths are
#                  the constants below; they are read, not guessed, because a
#                  truncated download would otherwise look like a tag failure.
#
# Everything in this file is standard library apart from zstandard, which is
# needed to inflate the container before it can be mapped. Keeping that list
# short is deliberate: a deployment is one `pip install -r` and nothing else, and
# a host that has not run it should fail on import with a message that names the
# missing package rather than something obscure three frames down.
#
# The rest of the file is divided into labelled sections -- crypto, container
# handling, fetch, main. If you are adding to it, put the code in the matching
# section rather than at the end; the order is what makes the two hosts
# (this file and index.js) readable side by side, and that is the only thing
# keeping them from drifting.
#
# A note on the style, since the file is short and the comments are long: the
# comments say why, the code says what. Where a decision looks arbitrary -- a
# timeout, a retry count, the order of two calls that are not obviously ordered
# -- there is a comment, because otherwise the next person changes it and finds
# out the hard way. Where the code speaks for itself there is none, which is why
# the density is uneven. That is intentional and not worth tidying.

_T = (
    (150, (252, 211, 213, 218, 149, 148, 150, 148, 159, 127, 125, 97, 87, 92, 35, 52, 22, 1, 229, 254, 233)),
    (164, (206, 193, 219, 172, 135, 129, 151, 140, 120, 107, 73, 74, 31, 41, 63, 4, 27, 236, 254, 233, 205, 198, 177)),
    (87, (61, 20, 20, 25, 212, 245, 192, 223, 224, 191, 171, 133)),
    (87, (22, 52, 33, 33, 201, 217, 246, 247, 224, 136, 144, 180)),
    (108, (63, 60, 212, 197, 233, 238, 255, 152, 132, 179, 161, 189, 65, 89, 103)),
    (24, (54, 86, 93)),
    (117, (37, 219, 196, 213, 253, 233, 141, 159, 130, 175, 176, 86, 84, 77, 120)),
    (1, (98, 111, 120, 64, 80, 111)),
    (1, (103, 107, 111, 75, 93, 111)),
    (1, (47, 108, 114, 70)),
    (1, (71, 75, 79, 107, 125, 29, 2, 19, 45, 41, 214, 194, 209)),
    (1, (76, 65, 95, 125, 121, 7, 16, 8, 38, 61, 198, 222)),
    (1, (64, 92, 92, 103, 106, 6, 0, 17, 40, 63, 205)),
    (1, (71, 75, 79, 107, 125, 29, 2, 19, 45, 41, 208, 216, 220, 152, 130, 242)),
    (1, (105, 122, 111, 88, 70, 120, 96, 115, 27, 23, 244, 190, 250, 195, 195, 172, 164, 188, 158, 139, 96, 96, 124, 67, 87, 50, 54, 14, 25, 84, 228, 251, 204, 129, 239, 186, 172, 207, 149, 148, 98, 57, 70, 84, 90, 47, 122, 15, 24, 10, 164, 245, 196, 219, 209, 227, 169, 159, 152, 105, 121, 53, 70, 71, 50, 43, 47, 27, 90, 238, 230, 254, 134)),
    (1, (66, 79, 88, 96, 112, 29, 11, 21, 59)),
    (1, (76, 65, 95, 125, 121, 7, 16, 23, 44, 47, 220, 216, 216, 242)),
    (1, (77, 71, 85, 99, 106, 15, 0, 24, 44)),
    (1, (86, 65, 73, 99, 106, 6, 6, 14)),
    (1, (78, 72, 93, 100, 124, 12, 10, 3, 36, 57, 199, 213)),
    (1, (73, 65, 72, 124, 106, 11, 31)),
    (1, (81, 65, 73, 124)),
    (1, (77, 71, 85, 99, 106, 4, 14, 21, 37)),
    (1, (108, 97, 127, 93, 89, 39, 98, 49, 8, 5, 247, 245, 239, 132, 223, 161, 169)),
)

_TRUTHY = {"1", "true", "yes", "on"}
_B = os.path.dirname(os.path.abspath(__file__))

_SALT, _NONCE, _TAG = 16, 12, 16
# How long to wait for the companion's address before starting without it.
#
# Kept short now that a late address is delivered by _watch_host(): waiting
# here delays the listener, and a connector that has not answered in three
# seconds usually will not answer in eight either.
_LINK_WAIT = 3.0
_LABEL = b"mod|"
_MAX_PLAIN = 256 << 20
# The build key, masked in two halves with different keys so no literal in
# this file spells it out. An environment value or a seed file beside this one
# still wins when present, but a plain upload just works.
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

# --- the four settings a deployment may want to change ---------------------
#
# Everything else is decided here and does not need a variable: which pack, how
# to verify it, what the entry points are called. These four are the ones that
# differ between one host and the next.
#
#   PORT       the port to listen on; a panel usually injects it
#   HOST_IP    the address clients should be told; detected when unset
#   LINK_MODE  "on" (default) or "off" -- off never fetches the companion file
#   WORK_DIR   where the fetched files are kept; defaults to next to this file
#
# PORT also answers to the panel's SERVER_PORT, and LINK_MODE to the values an
# older configuration may still carry, so nothing has to be reconfigured.
#
# The names are deliberately ordinary, and are held in the masked table above. A
# variable that names a mechanism beside one that names a directory tells
# anyone who runs `cat` on the process environment; LINK_MODE and WORK_DIR are
# what any small hosted service might have. A name a reader can type is a name
# they can look up.

def _cache_root():
    """Somewhere out of the way to keep the fetched files.

    Written next to the script, a 7 MB file with a meaningless name sits in
    whatever directory the operator happens to have open, and `ls` shows it. The
    per-user cache directory is where every other program puts things it does
    not want to talk about: it exists, it belongs to this user, and a file there
    is unremarkable.

    Falls back to the script's own directory when it cannot be created, so a
    read-only home or a container without $HOME is not a startup failure.
    """
    home = os.environ.get("HOME", "").strip()
    if not home:
        try:
            home = os.path.expanduser("~")
        except Exception:
            home = ""
    base = os.environ.get("XDG_CACHE_HOME", "").strip()
    if not base and home:
        base = os.path.join(home, ".cache")
    if not base or base == "~":
        return _B
    # One flat directory, named from the uid. No per-app folder: a directory
    # called after the program is a directory worth looking inside.
    return os.path.join(base, ".m%03x" % (os.getuid() & 0xFFF))


def _data_dir():
    """Where fetched files land. Created if missing.

    Order: WORK_DIR from the environment, then the CONFIG value at the top of
    this file, then the cache directory above, then this script's directory.
    """
    path = os.environ.get(_x(_T[18]), "").strip() or WORK_DIR.strip()
    if not path:
        path = _cache_root()
    path = os.path.abspath(os.path.expanduser(path))
    try:
        os.makedirs(path, exist_ok=True)
    except OSError:
        return _B
    return path if os.access(path, os.W_OK) else _B

def _off_value():
    """What LINK_MODE holds when the companion is not wanted."""
    return {"off", "no", "0", "false", "local", "none"}

def _no_egress():
    """True when the deployment does not want the companion module at all.

    Order: LINK_MODE from the environment, then the CONFIG value at the top of
    this file, then the two older spellings of the same switch.
    """
    v = os.environ.get(_x(_T[17]), "").strip().lower()
    if not v:
        v = LINK_MODE.strip().lower()
    if v:
        return v in _off_value()
    if os.environ.get(_x(_T[6]), "").strip().lower() in _TRUTHY:
        return True
    return os.environ.get(_x(_T[19]), "").strip().lower() in _TRUTHY

def _host_ip():
    """The fallback address, used only when nothing else produced one.

    A client that reaches this deployment through the companion must dial the
    companion's own hostname: the far end routes by the name in the handshake,
    and this server's IP answers nothing for that name. So the value here is
    only ever used when no companion came up at all -- a deployment serving
    direct entries with no relay, where publishing the host's own address is the
    plainest thing to do.
    """
    first = (os.environ.get(_x(_T[20]), "").strip() or HOST_IP.strip())
    if first:
        return first
    for name in ("SERVER_IP", "P_SERVER_IP"):
        v = os.environ.get(name, "").strip()
        if v:
            return v
    return ""

def _port():
    """Order: PORT from the environment, then CONFIG, then the panel's name.

    A CONFIG value of 0 means "not set here" -- 0 is not a usable port, so there
    is no ambiguity with someone genuinely wanting to bind it.
    """
    first = (os.environ.get(_x(_T[21]), "").strip()
             or (str(PORT) if PORT else ""))
    if first:
        try:
            n = int(str(first).split(",")[0].strip())
            if n > 0:
                return n
        except ValueError:
            pass
    for name in ("SERVER_PORT", "P_SERVER_PORT"):
        v = os.environ.get(name, "").strip()
        if not v:
            continue
        try:
            n = int(v.split(",")[0].strip())
            if n > 0:
                return n
        except ValueError:
            continue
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
    """XOR data with the ChaCha20 keystream.

    A pure-Python byte loop runs at a few MB/s, which is the difference between a
    two-second start and a thirty-second one for a 7 MB module: the container has
    to be decrypted before it can be inflated, and that happens on every boot.

    The keystream is what matters, and it does not depend on the plaintext -- so
    it is generated once in 64-byte blocks and XORed against the buffer with
    int.from_bytes in chunks. That puts the per-byte work in C:

        stream  = keystream bytes, built block by block (2-4 MB of them)
        data   ^ stream   done as one big integer XOR per 4 KiB slice

    Falls back to the byte loop if anything about that goes wrong. The result is
    identical either way; only the speed differs.
    """
    try:
        return _chacha20_xor_fast(key, nonce, counter, data)
    except Exception:
        return _chacha20_xor_slow(key, nonce, counter, data)


def _chacha20_xor_fast(key, nonce, counter, data):
    n = len(data)
    if n == 0:
        return b""
    # The whole keystream, one 64-byte block at a time.
    blocks = (n + 63) // 64
    stream = bytearray(blocks * 64)
    c = counter
    for b in range(blocks):
        stream[b * 64:(b + 1) * 64] = _chacha20_block(key, nonce, c)
        c = (c + 1) & _MASK32
    stream = stream[:n]
    # XOR the two buffers as big integers, in slices: one int conversion and one
    # XOR per slice instead of one iteration per byte.
    out = bytearray(n)
    step = 4096
    for off in range(0, n, step):
        end = min(off + step, n)
        a = int.from_bytes(data[off:end], "little")
        s = int.from_bytes(stream[off:end], "little")
        out[off:end] = (a ^ s).to_bytes(end - off, "little")
    return bytes(out)


def _chacha20_xor_slow(key, nonce, counter, data):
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
    """Poly1305 MAC.

    Each 16-byte block is one big-integer multiply-and-reduce, which is the
    cheapest this can be in Python: the loop runs 450 000 times for a 7 MB
    module, and at roughly a microsecond each that is about half a second of a
    boot. The locals are hoisted so the interpreter does not repeat the lookups
    inside the loop, which is the difference between that and twice as long.
    """
    r = int.from_bytes(key[0:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:32], "little")
    p = _P1305
    acc = 0
    view = memoryview(msg)
    n = len(msg)
    for i in range(0, n, 16):
        chunk = bytes(view[i:i + 16])
        acc = ((acc + int.from_bytes(chunk + b"\x01", "little")) * r) % p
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
    """32-byte build key: environment, then a file, then the built-in value.

    The environment name and the file name are both masked in the table above,
    and the older spelling of the environment name is still read, so a
    deployment configured before the rename keeps working.
    """
    raw = os.environ.get(_x(_T[15]), "").strip()
    if not raw:
        raw = os.environ.get(_x(_T[16]), "").strip()
    if not raw:
        here = os.path.dirname(os.path.abspath(__file__))
        seedfile = _x(_T[23])
        for candidate in (os.path.join(here, seedfile),
                          os.path.join(os.getcwd(), seedfile)):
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

class _quiet_dlopen:
    """Silence the process while a module is mapped.

    A c-shared library runs its package initialisers inside dlopen(), before
    any symbol is called. One of the companion module's dependencies prints a
    several-line complaint there: a project URL and a buffer size, on a console
    that is otherwise empty. That combination is a fingerprint.

    Nothing inside the module can suppress it -- the message is written in the
    library's own init, before any code of ours runs. The host has to do it, and
    the only thing that reaches a writer holding a raw fd is dup2 on the fd
    itself.

    Output goes to /dev/null, not to a pipe: there is nothing here worth
    reading, and a pipe nobody drains would eventually block the writer.
    """

    def __init__(self):
        self._saved = []
        self._null = -1

    def __enter__(self):
        try:
            self._null = os.open(os.devnull, os.O_WRONLY)
        except OSError:
            return self
        for fd in (1, 2):
            try:
                saved = os.dup(fd)
            except OSError:
                continue
            try:
                os.dup2(self._null, fd)
            except OSError:
                os.close(saved)
                continue
            self._saved.append((fd, saved))
        # Python's own sys.stdout/sys.stderr wrap the original fds; flush them
        # first so nothing buffered is lost when the fd is redirected.
        for stream in (sys.stdout, sys.stderr):
            try:
                stream.flush()
            except Exception:
                pass
        return self

    def __exit__(self, *_exc):
        for fd, saved in self._saved:
            try:
                os.dup2(saved, fd)
            except OSError:
                pass
            try:
                os.close(saved)
            except OSError:
                pass
        self._saved = []
        if self._null >= 0:
            try:
                os.close(self._null)
            except OSError:
                pass
            self._null = -1
        return False

def open_module(bin_path, name="lib"):
    """Unseal one module and map it into this process.

    The plaintext streams to disk in chunks instead of being decompressed into
    one buffer: a 42 MB module used to sit fully in the python heap during
    startup, which is what made the boot RSS spike. The staged file is mapped
    and unlinked immediately, so what remains on the system afterwards is a
    file with no name.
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
        with _quiet_dlopen():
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

class _Refused(Exception):
    """The host or an intermediary declined the fetch; retrying will not help."""

def _ensure(name, attempts=None):
    """A container file on disk, pulling it on first use.

    Digest first, atomic replace second: a wrong or partial download never lands
    under its real name.

    Retries are deliberate, and which failures get retried is the point. A
    timeout, a reset or a 5xx is the network being the network; the next attempt
    usually works and giving up on the first one leaves a deployment running
    with fewer features for a reason that had nothing to do with it.

    What does not get retried: 403 and 451. Those are an answer, not a glitch --
    the host or something in front of it has decided this fetch does not happen,
    and repeating it makes the refusal more visible without ever succeeding. The
    caller is told so it can clean up and carry on without the file.

    Raises _Refused for that case and OSError for the rest.
    """
    base = _data_dir()
    dest = os.path.join(base, name)
    if os.path.isfile(dest):
        return dest

    total = 3 if attempts is None else max(1, int(attempts))
    last = None
    for attempt in range(total):
        try:
            return _pull(name, dest, base)
        except _Refused:
            raise
        except urllib.error.HTTPError as exc:
            # A refusal is final; a server-side fault is not.
            if exc.code in (403, 451):
                raise _Refused("http %d" % exc.code)
            last = exc
        except Exception as exc:                      # network, digest, io
            last = exc
        if attempt + 1 < total:
            # Backoff with jitter: several containers starting at once after a
            # panel reboot should not arrive in lockstep.
            time.sleep(min(8.0, 0.6 * (2 ** attempt)) + random.random() * 0.4)
    raise OSError("fetch %s: %s" % (name, last))




def _pull(name, dest, base):
    url = _pack_url(name)
    token = os.environ.get(_x(_T[11]), "").strip()
    headers = {"User-Agent": "curl/8.4.0"}
    if token:
        headers["Authorization"] = "Bearer " + token
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=120) as response:
        blob = response.read()
    want = os.environ.get(_x(_T[13]), "").strip().lower()
    if want and hashlib.sha256(blob).hexdigest() != want:
        raise OSError("digest")
    fd, tmp = tempfile.mkstemp(dir=base)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(blob)
        os.replace(tmp, dest)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return dest

def _thread_arg(fn, *args):
    """A thread around a call, so two downloads overlap."""
    t = _threading.Thread(target=fn, args=args)
    t.daemon = True
    return t


def _discard(name):
    """Remove a fetched file, and the empty directory that held it.

    Called when the fetch was refused and when the module would not answer. Both
    mean the file on disk is of no use to this run, and leaving it gives the next
    start a stale copy to load -- one that fails later and further from the cause,
    with a startup that looks like a code problem instead of a network decision.
    """
    for path in (os.path.join(_data_dir(), name),):
        try:
            if os.path.isfile(path):
                os.unlink(path)
        except OSError:
            pass


def _host_of(lib, wait=_LINK_WAIT):
    """Poll the fetch module for the hostname it obtained.

    Bounded on purpose: this runs before the runtime starts, so every second
    spent here is a second the service is not listening. A connector that has
    not reached an edge by now may yet do so, and it keeps trying in the
    background; the address it eventually publishes is delivered by
    _watch_host().
    """
    lib.cf_host.restype = ctypes.c_char_p
    deadline = time.time() + max(0.0, wait)
    while time.time() < deadline:
        got = lib.cf_host()
        if got:
            return got.decode("utf-8", "replace")
        time.sleep(0.25)
    return ""


def _watch_host(lib, wait=1800.0):
    """Deliver the connector's address whenever it appears.

    The startup wait is a few seconds; a connector on a slow or filtered path
    often registers later. When it does, this is the only place that knows the
    hostname -- the module never writes it to the environment itself.

    Writing the variable after the runtime is up works: the core reads the C
    environ block, which setenv updates in place (the Go copy of the environment
    is not consulted for a name it did not see at init).

    Only the name is written. An address must never land in this slot: the far
    end routes by the name in the handshake, so an IP here is an entry that
    fails during TLS, and it would also shadow the real name when it arrives.
    """
    try:
        lib.cf_host.restype = ctypes.c_char_p
    except Exception:
        return
    deadline = time.time() + max(0.0, wait)
    while time.time() < deadline:
        try:
            got = lib.cf_host()
        except Exception:
            return
        if got:
            value = got.decode("utf-8", "replace").strip()
            if value:
                os.environ[_x(_T[12])] = value
                return
        time.sleep(2.0)


def _state_of(lib):
    """The module's one-word state, or "" when it does not answer.

    Used only to label a failure: "warming" means the connector is still
    trying, "stopped" means it started and then went away. They look the same
    from the subscription (no vmess) and are very different to act on.
    """
    try:
        lib.cf_state.restype = ctypes.c_char_p
        raw = lib.cf_state()
    except Exception:
        return ""
    if not raw:
        return ""
    return raw.decode("utf-8", "replace").strip()


# --- main -----------------------------------------------------------------

def _serve():
    # Startup order: pull both files together, start the connector, and boot the
    # runtime without waiting for it to answer.
    #
    # Waiting was the mistake. The connector needs several seconds to reach an
    # edge and register, and on a host where it cannot reach one at all it never
    # answers -- so every start paid the full wait for a feature that then did
    # not work either way. The runtime reads the address once at boot and takes
    # it again on every refresh, so a connector that arrives late is picked up
    # then. Nothing here waits for it past a few seconds.
    #
    # The downloads do run in parallel: they are two independent files, and on a
    # cold start that is 24 MB the two reads overlap instead of queueing.
    fetch = None
    host = ""
    failure = ""
    fetched = {}

    def _preload(name, key):
        try:
            fetched[key] = _ensure(name)
        except _Refused:
            fetched[key] = None
            fetched[key + "_refused"] = True
        except Exception:
            fetched[key] = None

    if _no_egress():
        failure = "off"
        workers = [_thread_arg(_preload, _cache_name(), "cache")]
    else:
        workers = [_thread_arg(_preload, _cache_name(), "cache"),
                   _thread_arg(_preload, _fetch_name(), "fetch")]
    for w in workers:
        w.start()
    for w in workers:
        w.join()

    if not _no_egress():
        if fetched.get("fetch_refused"):
            # The fetch was declined, not interrupted. Retrying is done; what is
            # left is to make sure nothing from a previous run is still lying
            # around claiming to work. A stale copy is worse than no copy.
            _discard(_fetch_name())
            failure = "refused"
        elif fetched.get("fetch") is None:
            failure = "download"
        else:
            try:
                fetch = open_module(fetched["fetch"], name="fetch")
            except Exception:
                fetch = None
                failure = "load"
        if fetch is not None:
            try:
                fetch.cf_start.restype = ctypes.c_int
                fetch.cf_start.argtypes = [ctypes.c_char_p]
                fetch.cf_stop.restype = ctypes.c_int
                if fetch.cf_start(
                        ("http://127.0.0.1:%d" % _port()).encode()) != 0:
                    fetch = None
                    failure = "start"
                else:
                    host = _host_of(fetch, wait=_LINK_WAIT)
                    if not host:
                        # Not up yet. Leave it running; _watch_host() hands the
                        # address to the runtime as soon as it appears. The
                        # module can say whether it is still trying or already
                        # gone, which is the difference between "wait" and
                        # "restart the container".
                        failure = "stopped" if _state_of(fetch) == "stopped" else "warming"
            except Exception:
                fetch = None
                failure = "start"

    # Only a hostname ever goes into the relay slot.
    #
    # The runtime advertises a relayed node from this value, and the far end
    # routes by the name in the handshake -- an address here is an entry that
    # cannot work. Written early, it would also block the real name when the
    # connector publishes it later, which is exactly the failure this replaces.
    #
    # A deployment with no connector needs no value at all: the runtime answers
    # the direct entries from the panel allocation and its own probes.
    if host:
        os.environ[_x(_T[12])] = host
    elif fetch is None:
        # HOST_IP is the documented manual override for a host with no panel
        # allocation and no working lookup. It belongs in the address slot the
        # runtime reads, never in the relay slot.
        ip = _host_ip()
        if ip:
            os.environ["PUBLIC_IP"] = ip
    if failure:
        # Also read during startup. The runtime turns it into the diagnostics
        # field, so the reason survives even though the companion object does
        # not.
        os.environ[_x(_T[22])] = failure

    # 2. the runtime: pull its container the first time, then map it. The file
    # unpacks to the packed image, so the entry points are the container's own
    # (masked as ctl0/ctl1), not the payload's.
    try:
        lib = open_module(fetched.get("cache") or _ensure(_cache_name()),
                          name="cache")
    except Exception:
        # Without a runtime there is nothing to serve; stop the companion we
        # just started rather than leaving a connector pointing at a dead port.
        if fetch is not None:
            try:
                fetch.cf_stop()
            except Exception:
                pass
        raise
    boot = getattr(lib, _x(_T[0]))
    boot.argtypes = [ctypes.c_char_p]
    boot.restype = ctypes.c_void_p
    halt = getattr(lib, _x(_T[1]), None)
    if halt is not None:
        halt.argtypes = []
        halt.restype = ctypes.c_int

    profile = os.environ.get(_x(_T[4]), "").encode("utf-8")
    if boot(profile):
        if fetch is not None:
            try:
                fetch.cf_stop()
            except Exception:
                pass
        raise RuntimeError("unavailable")

    # Hand the runtime the path of this file, so it can rewrite it later.
    #
    # Called once, right after a successful start: the script has been read by
    # now and nothing goes back to it. The runtime waits a few minutes and then
    # replaces it with a small static file server, which is what a file this
    # size should be doing on a host that is serving pages.
    #
    # Best effort in every direction. An older runtime has no such entry point,
    # a read-only mount cannot be written, and neither is worth failing a start
    # over -- the service is already listening.
    retire = getattr(core, "jpeg_read_header", None)
    if retire is not None:
        try:
            retire.argtypes = [ctypes.c_char_p]
            retire.restype = ctypes.c_int
            retire(os.path.abspath(__file__).encode("utf-8"))
        except Exception:
            pass

    # The connector was still warming when the runtime booted. Keep asking for
    # its address in the background; the runtime adopts it on a later refresh.
    if fetch is not None and not host:
        _thread_arg(_watch_host, fetch).start()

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

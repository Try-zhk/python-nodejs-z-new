#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gen_guard_strings.py -- emit tools/guard_strings.h.

Every path and marker the loader probes at runtime lives in one XOR'd blob so
`strings librt-x86.so | grep -i frida` returns nothing. Regenerate after
editing PAIRS:

    python3 tools/gen_guard_strings.py > tools/guard_strings.h

The obfuscation is per-byte: blob[i] = plain[i] ^ (0xA7 + i * 13).  That is not
a secret (the decoder sits right next to the blob), it removes the free grep
and the enum-only indirection removes the readable call sites too.
"""

import sys

PAIRS = [
    # (enum name, plaintext)
    ("GS_STATUS", "/proc/self/status"),
    ("GS_TRACER", "TracerPid:"),
    ("GS_MAPS", "/proc/self/maps"),
    ("GS_ENVIRON", "/proc/self/environ"),
    ("GS_CPUINFO", "/proc/cpuinfo"),
    ("GS_DMI_PROD", "/sys/class/dmi/id/product_name"),
    ("GS_DMI_VEND", "/sys/class/dmi/id/sys_vendor"),
    ("GS_COMM", "/proc/self/comm"),
    ("GS_SELFEXE", "/proc/self/exe"),
    ("GS_PROC_FD", "/proc/self/fd/"),
    ("GS_TMP_DIR", "/tmp"),
    ("GS_SHM_DIR", "/dev/shm"),
    # Debugger and instrumentation markers.
    ("GS_MK_FRIDA", "frida"),
    ("GS_MK_GUM", "gum-js-loop"),
    ("GS_MK_LINJECT", "linjector"),
    ("GS_MK_GDB", "gdb"),
    ("GS_MK_LLDB", "lldb-server"),
    ("GS_MK_IDA", "idapro"),
    ("GS_MK_X64DBG", "x64dbg"),
    ("GS_MK_GHIDRA", "ghidra"),
    ("GS_MK_R2", "radare2"),
    ("GS_MK_STRACE", "strace"),
    # Environment knobs a debugger or a loader-shim uses.
    ("GS_ENV_PRELOAD", "LD_PRELOAD"),
    ("GS_ENV_AUDIT", "LD_AUDIT"),
    ("GS_ENV_DEBUG", "LD_DEBUG"),
    ("GS_ENV_DYLD", "DYLD_INSERT_LIBRARIES"),
    # Hypervisor / container fingerprints.
    ("GS_HV_QEMU", "qemu"),
    ("GS_HV_KVM", "kvm"),
    ("GS_HV_VBOX", "virtualbox"),
    ("GS_HV_INNOTEK", "innotek"),
    ("GS_HV_VMWARE", "vmware"),
    ("GS_HV_XEN", "xen"),
    ("GS_HV_BHYVE", "bhyve"),
    ("GS_HV_BOCHS", "bochs"),
    ("GS_HV_PARALLELS", "parallels"),
    ("GS_HV_FLAG", "hypervisor"),
    # Diagnostics: never printed normally, but the loader still needs words.
    ("GS_MSG_UNAVAILABLE", "unavailable"),
    ("GS_MSG_INIT", "initialize"),
    ("GS_MSG_RESOURCE", "resource"),
    ("GS_MSG_IMAGE", "image"),
    ("GS_MSG_INVALID", "invalid"),
    # Cover-story names for the in-memory image, so /proc/self/maps reads as a
    # boring shared library instead of "memfd:payload".
    ("GS_COVER_1", "_openssl.cpython-311-x86_64-linux-gnu"),
    ("GS_COVER_2", "_cffi_backend.cpython-311-x86_64-linux-gnu"),
    ("GS_COVER_3", "orjson.cpython-311-x86_64-linux-gnu"),
    ("GS_COVER_4", "_lz4.cpython-311-x86_64-linux-gnu"),
    # Environment names scrubbed out of /proc/self/environ once the runtime has
    # read them. Both spellings: the neutral ones are what a new setup uses, the
    # old ones are what an existing deployment still carries, and the alias table
    # means both are live.
    ("GS_EN_ARGO", "TUNNEL_SECRET"),
    ("GS_EN_ARGO_LEGACY", "ARGO_AUTH"),
    ("GS_EN_ARGO_DOMAIN", "ARGO_DOMAIN"),
    ("GS_EN_SUB", "ACCESS_TOKEN"),
    ("GS_EN_SUB_LEGACY", "SUB_TOKEN"),
    ("GS_EN_SUB_PATH", "SUB_PATH"),
    ("GS_EN_TG", "NOTIFY_TOKEN"),
    ("GS_EN_TG_LEGACY", "TG_BOT_TOKEN"),
    ("GS_EN_HOST", "PUBLIC_HOST"),
    ("GS_EN_PATH", "API_PATH"),
    ("GS_EN_TUNNEL", "TUNNEL_TOKEN"),
    ("GS_EN_PROXY", "TUNNEL_PROXY"),
    ("GS_EN_LRT", "LRT_TOKEN"),
    # S-new2 (red round 5): the identity and notify names the first list
    # missed -- same nine names as the Go list in stealth_linux.go, kept
    # in step with it. The loader's second pass runs after the core's
    # scrub, so these are belt-and-braces for a value that arrived
    # through the environment at all.
    ("GS_EN_UUID", "UUID"),
    ("GS_EN_UID", "UID"),
    ("GS_EN_TUUID", "TUUID"),
    ("GS_EN_PASSWORD", "PASSWORD"),
    ("GS_EN_PROXY_PASSWORD", "PROXY_PASSWORD"),
    ("GS_EN_NOTIFY_CHAT", "NOTIFY_CHAT"),
    ("GS_EN_TG_CHAT_ID", "TG_CHAT_ID"),
    ("GS_EN_UDP_MASK_KEY", "UDP_MASK_KEY"),
    ("GS_EN_HY2_OBFS_PWD", "HY2_OBFS_PWD"),
    # Core ABI symbols, resolved by dlsym after the payload is mapped.
    ("GS_ABI_START", "rt0"),
    ("GS_ABI_STOP", "rt1"),
    ("GS_ABI_DIAG", "rt2"),
    ("GS_ABI_RETIRE", "rt3"),
    # Decoy responder: when the payload does not decode, the panel port still
    # has to answer like a boring static site (a closed port is a louder
    # signal than a static page).
    ("GS_LOG_DEBUG", "DEBUG_LOG"),
    ("GS_ENV_HARDEN", "KSRT_HARDEN"),
    ("GS_ENV_STEALTH", "KSRT_STEALTH"),
    ("GS_ENV_GATE", "KSRT_GATE"),
    ("GS_VAL_OFF", "off"),
    ("GS_VAL_NORMAL", "normal"),

    ("GS_ENV_MODE", "KSRT_MODE"),
    ("GS_MODE_DECOY", "decoy"),
    ("GS_ENV_PORT1", "SERVER_PORT"),
    ("GS_ENV_PORT2", "P_SERVER_PORT"),
    ("GS_ENV_PORT3", "APP_PORT"),
    ("GS_ENV_PORT4", "WEB_PORT"),
    ("GS_DATE_FMT", "%s, %02d %s %d %02d:%02d:%02d GMT"),
    ("GS_ETAG_VAL", "\"65a1b2c3-4a0\""),
    ("GS_HTTP_OK",
     "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nDate: %s\r\n"
     "Content-Type: text/html\r\nContent-Length: %d\r\n"
     "Last-Modified: %s\r\nConnection: close\r\nETag: %s\r\n"
     "Accept-Ranges: bytes\r\n\r\n"),
    ("GS_HTTP_404",
     "HTTP/1.1 404 Not Found\r\nServer: nginx/1.24.0\r\nDate: %s\r\n"
     "Content-Type: text/html\r\nContent-Length: %d\r\n"
     "Connection: close\r\n\r\n"),
    ("GS_HTML_404",
     "<html><head><title>404 Not Found</title></head><body>"
     "<center><h1>404 Not Found</h1></center><hr><center>nginx/1.24.0</center>"
     "</body></html>"),
    ("GS_DECOY_PAGE",
     "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
     "<title>Kestrel Studio</title><meta name=\"viewport\" "
     "content=\"width=device-width,initial-scale=1\">"
     "<style>body{margin:0;font:16px/1.6 -apple-system,Segoe UI,Roboto,sans-serif;"
     "color:#1c1c1e;background:#faf9f7}main{max-width:720px;margin:12vh auto;"
     "padding:0 24px}h1{font-size:28px;letter-spacing:-0.02em;margin:0 0 8px}"
     "p{color:#5b5b60;margin:0 0 14px}footer{margin-top:36px;font-size:13px;"
     "color:#8a8a8f}</style></head><body><main><h1>Kestrel Studio</h1>"
     "<p>Independent product design and engineering studio.</p>"
     "<p>We build calm interfaces for teams that ship on a schedule.</p>"
     "<footer>&copy; 2026 Kestrel Studio</footer></main></body></html>"),
    ("GS_JS_RUN", "running"),
    ("GS_JS_MODE", "mode"),
    ("GS_JS_PORT", "port"),
    ("GS_JS_TRUE", "true"),

]


def enc(s: str) -> bytes:
    raw = s.encode("utf-8")
    return bytes(b ^ ((0xA7 + i * 13) & 0xFF) for i, b in enumerate(raw))


def main() -> int:
    names = [n for n, _ in PAIRS]
    if len(set(names)) != len(names):
        print("duplicate enum names", file=sys.stderr)
        return 2

    blob = bytearray()
    offs, lens = [], []
    for _, p in PAIRS:
        e = enc(p)
        offs.append(len(blob))
        lens.append(len(e))
        blob += e

    out = ["/* Generated by tools/gen_guard_strings.py -- do not edit. */",
           "#ifndef GUARD_STRINGS_H",
           "#define GUARD_STRINGS_H",
           "",
           "enum gs_id {"]
    out += ["\t%s," % n for n in names]
    out += ["\tGS_COUNT", "};", ""]
    out.append("static const unsigned char gs_blob[%d] = {" % len(blob))
    for i in range(0, len(blob), 12):
        out.append("\t" + ", ".join("0x%02x" % b for b in blob[i:i + 12]) + ",")
    out.append("};")
    out.append("")
    out.append("static const unsigned short gs_off[GS_COUNT] = {")
    out.append("\t" + ", ".join(str(o) for o in offs))
    out.append("};")
    out.append("")
    out.append("static const unsigned short gs_len[GS_COUNT] = {")
    out.append("\t" + ", ".join(str(n) for n in lens))
    out.append("};")
    out.append("")
    out.append("#endif /* GUARD_STRINGS_H */")
    print("\n".join(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

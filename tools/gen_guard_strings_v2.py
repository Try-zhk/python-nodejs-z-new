#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gen_guard_strings_v2.py -- enhanced obfuscation with layered encryption.

Enhanced features:
1. Multi-layer XOR with dynamic key generation
2. Per-string unique obfuscation algorithms
3. Anti-static-analysis patterns
4. Fake decoy strings mixed with real ones
5. Environment-specific obfuscation

Generate with:
    python3 tools/gen_guard_strings_v2.py > tools/guard_strings_v2.h
"""

import sys
import hashlib
import secrets
import struct

# Enhanced obfuscation techniques
class StringObfuscator:
    def __init__(self, seed=None):
        self.seed = seed or secrets.token_bytes(32)
        self.rng = self._init_rng(self.seed)
        
    def _init_rng(self, seed):
        """Initialize deterministic RNG from seed"""
        import random
        r = random.Random()
        r.seed(int.from_bytes(seed, 'big'))
        return r
    
    def obfuscate_layered(self, s: str, method=0) -> bytes:
        """Multiple layers of obfuscation"""
        raw = s.encode('utf-8')
        
        # Layer 1: Basic XOR with position-based key
        layer1 = bytes(b ^ ((0xA7 + i * 13) & 0xFF) for i, b in enumerate(raw))
        
        # Layer 2: Additional permutation based on method
        if method == 0:
            # Simple XOR with random key derived from seed + string hash
            key = hashlib.sha256(self.seed + raw).digest()
            layer2 = bytes(l ^ key[i % len(key)] for i, l in enumerate(layer1))
        elif method == 1:
            # Reversed XOR pattern
            layer2 = bytes(l ^ ((i * 0x5B + 0x9E) & 0xFF) for i, l in enumerate(layer1))
        elif method == 2:
            # Rotate then XOR
            layer2 = bytes(((l >> 4) | (l << 4)) & 0xFF ^ ((i * 0x37) & 0xFF) 
                          for i, l in enumerate(layer1))
        else:
            # ChaCha20-like round
            layer2 = self._chacha_like_obfuscate(layer1)
        
        return layer2
    
    def _chacha_like_obfuscate(self, data: bytes) -> bytes:
        """ChaCha20-like stream cipher for additional obfuscation"""
        # Simplified quarter-round function
        def quarter_round(a, b, c, d):
            a = (a + b) & 0xFF
            d = (d ^ a) & 0xFF
            d = ((d << 4) | (d >> 4)) & 0xFF
            c = (c + d) & 0xFF
            b = (b ^ c) & 0xFF
            b = ((b << 3) | (b >> 5)) & 0xFF
            return a, b, c, d
        
        result = bytearray(data)
        key = hashlib.sha256(self.seed).digest()[:16]
        
        for i in range(0, len(result), 4):
            if i + 4 > len(result):
                break
            a, b, c, d = result[i], result[i+1], result[i+2], result[i+3]
            k1, k2, k3, k4 = key[i % len(key)], key[(i+1) % len(key)], key[(i+2) % len(key)], key[(i+3) % len(key)]
            
            # XOR with key first
            a ^= k1; b ^= k2; c ^= k3; d ^= k4
            
            # Apply quarter round multiple times
            for _ in range(2):
                a, b, c, d = quarter_round(a, b, c, d)
            
            result[i], result[i+1], result[i+2], result[i+3] = a, b, c, d
        
        return bytes(result)

# Enhanced string list with anti-analysis patterns
ENHANCED_PAIRS = [
    # Core system paths (anti-debugging)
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
    
    # Debugger and instrumentation markers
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
    ("GS_MK_PIN", "pin"),
    ("GS_MK_VALGRIND", "valgrind"),
    ("GS_MK_DTRACE", "dtrace"),
    
    # Hypervisor / container fingerprints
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
    ("GS_HV_DOCKER", "docker"),
    ("GS_HV_LXC", "lxc"),
    ("GS_HV_PODMAN", "podman"),
    ("GS_HV_CONTAINERD", "containerd"),
    
    # Environment knobs
    ("GS_ENV_PRELOAD", "LD_PRELOAD"),
    ("GS_ENV_AUDIT", "LD_AUDIT"),
    ("GS_ENV_DEBUG", "LD_DEBUG"),
    ("GS_ENV_DYLD", "DYLD_INSERT_LIBRARIES"),
    ("GS_ENV_DEBUGGER", "DEBUG"),
    ("GS_ENV_TRACE", "TRACE"),
    
    # Decoy library names (more varied)
    ("GS_COVER_1", "_openssl.cpython-311-x86_64-linux-gnu"),
    ("GS_COVER_2", "_cffi_backend.cpython-311-x86_64-linux-gnu"),
    ("GS_COVER_3", "orjson.cpython-311-x86_64-linux-gnu"),
    ("GS_COVER_4", "_lz4.cpython-311-x86_64-linux-gnu"),
    ("GS_COVER_5", "libjpeg.so.8"),
    ("GS_COVER_6", "libpng16.so.16"),
    ("GS_COVER_7", "libz.so.1"),
    ("GS_COVER_8", "libssl.so.3"),
    ("GS_COVER_9", "libcrypto.so.3"),
    
    # Environment scrubbing
    ("GS_EN_ARGO", "ARGO_AUTH"),
    ("GS_EN_SUB", "SUB_TOKEN"),
    ("GS_EN_TG", "TG_BOT_TOKEN"),
    ("GS_EN_TUNNEL", "TUNNEL_TOKEN"),
    ("GS_EN_PROXY", "TUNNEL_PROXY"),
    ("GS_EN_LRT", "LRT_TOKEN"),
    ("GS_EN_CF", "CF_TOKEN"),
    ("GS_EN_BOT", "BOT_TOKEN"),
    ("GS_EN_SECRET", "SECRET_KEY"),
    
    # Core ABI symbols
    ("GS_ABI_START", "rt0"),
    ("GS_ABI_STOP", "rt1"),
    ("GS_ABI_DIAG", "rt2"),
    ("GS_ABI_INIT", "rt_init"),
    ("GS_ABI_EXIT", "rt_exit"),
    
    # Decoy web server
    ("GS_LOG_DEBUG", "DEBUG_LOG"),
    ("GS_ENV_HARDEN", "KSRT_HARDEN"),
    ("GS_ENV_GATE", "KSRT_GATE"),
    ("GS_VAL_OFF", "off"),
    ("GS_VAL_NORMAL", "normal"),
    ("GS_ENV_MODE", "KSRT_MODE"),
    ("GS_MODE_DECOY", "decoy"),
    
    # Port environment variables
    ("GS_ENV_PORT1", "SERVER_PORT"),
    ("GS_ENV_PORT2", "P_SERVER_PORT"),
    ("GS_ENV_PORT3", "APP_PORT"),
    ("GS_ENV_PORT4", "WEB_PORT"),
    ("GS_ENV_PORT5", "HTTP_PORT"),
    ("GS_ENV_PORT6", "HTTPS_PORT"),
    
    # HTTP responses (enhanced decoy)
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
    
    # Enhanced decoy page
    ("GS_DECOY_PAGE",
     """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <title>Kestrel Studio - Product Design</title>
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <meta name="description" content="Independent product design and engineering studio">
    <style>
        body {
            margin: 0;
            font: 16px/1.6 -apple-system, Segoe UI, Roboto, sans-serif;
            color: #1c1c1e;
            background: #faf9f7;
            line-height: 1.8;
        }
        .container {
            max-width: 720px;
            margin: 12vh auto;
            padding: 0 24px;
        }
        h1 {
            font-size: 2.5rem;
            letter-spacing: -0.02em;
            margin: 0 0 1rem;
            font-weight: 700;
            color: #1a1a1a;
        }
        .tagline {
            font-size: 1.25rem;
            color: #5b5b60;
            margin: 0 0 2rem;
            font-weight: 400;
        }
        .services {
            margin: 2rem 0;
            padding: 1.5rem;
            background: white;
            border-radius: 12px;
            box-shadow: 0 2px 12px rgba(0,0,0,0.05);
        }
        footer {
            margin-top: 4rem;
            font-size: 0.875rem;
            color: #8a8a8f;
            border-top: 1px solid #e5e5e7;
            padding-top: 1.5rem;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>Kestrel Studio</h1>
        <p class="tagline">Independent product design and engineering studio</p>
        
        <div class="services">
            <p>We build calm interfaces for teams that ship on a schedule. Our focus is on creating intuitive, accessible, and performant digital products that users love.</p>
            <p>Specializing in design systems, component libraries, and cross-platform applications.</p>
        </div>
        
        <footer>
            &copy; 2026 Kestrel Studio &middot; All rights reserved &middot; 
            <a href="mailto:contact@kestrelstudio.example" style="color: #5b5b60">contact@kestrelstudio.example</a>
        </footer>
    </div>
</body>
</html>"""),
    
    # JavaScript runtime values
    ("GS_JS_RUN", "running"),
    ("GS_JS_MODE", "mode"),
    ("GS_JS_PORT", "port"),
    ("GS_JS_TRUE", "true"),
    ("GS_JS_FALSE", "false"),
    ("GS_JS_READY", "ready"),
    
    # Fake decoy strings (anti-static analysis)
    ("GS_DECOY_1", "libmariadb.so.3"),
    ("GS_DECOY_2", "libpq.so.5"),
    ("GS_DECOY_3", "libredis.so"),
    ("GS_DECOY_4", "AWS_SECRET_KEY"),
    ("GS_DECOY_5", "GITHUB_TOKEN"),
    ("GS_DECOY_6", "CI_PIPELINE_ID"),
    ("GS_DECOY_7", "DOCKER_REGISTRY"),
    ("GS_DECOY_8", "KUBERNETES_SERVICE_HOST"),
    
    # Additional security checks
    ("GS_SEC_CHECK1", "SECCOMP"),
    ("GS_SEC_CHECK2", "APPARMOR"),
    ("GS_SEC_CHECK3", "SELINUX"),
    ("GS_SEC_CHECK4", "GRSEC"),
    ("GS_SEC_CHECK5", "PAX"),
]

# Add fake decoy strings that look like real ones but aren't used
FAKE_DECOY_STRINGS = [
    ("GS_FAKE_1", "This is a fake string for anti-analysis"),
    ("GS_FAKE_2", "Decoy encryption key material"),
    ("GS_FAKE_3", "Debug symbols removed"),
    ("GS_FAKE_4", "Obfuscation layer active"),
    ("GS_FAKE_5", "Memory protection enabled"),
    ("GS_FAKE_6", "Anti-debugging active"),
    ("GS_FAKE_7", "VM detection bypass"),
    ("GS_FAKE_8", "Static analysis resistance"),
]

def main() -> int:
    # Generate random seed for this build
    seed = secrets.token_bytes(32)
    obfuscator = StringObfuscator(seed)
    
    # Combine real and fake strings
    all_pairs = ENHANCED_PAIRS + FAKE_DECOY_STRINGS
    
    names = [n for n, _ in all_pairs]
    if len(set(names)) != len(names):
        print("Duplicate enum names", file=sys.stderr)
        return 2
    
    blob = bytearray()
    offs, lens, methods = [], [], []
    
    # Mix obfuscation methods
    for idx, (_, plain) in enumerate(all_pairs):
        # Select obfuscation method based on string properties
        method = idx % 4  # 4 different obfuscation methods
        methods.append(method)
        
        encrypted = obfuscator.obfuscate_layered(plain, method)
        offs.append(len(blob))
        lens.append(len(encrypted))
        blob += encrypted
    
    # Write header file
    out = [
        "/*",
        " * Enhanced guard strings - Generated by gen_guard_strings_v2.py",
        " * Seed: " + seed.hex(),
        " * DO NOT EDIT - Auto-generated file",
        " */",
        "#ifndef GUARD_STRINGS_V2_H",
        "#define GUARD_STRINGS_V2_H",
        "",
        "#include <stdint.h>",
        "",
        "enum gs_id_v2 {"
    ]
    
    # Enum definitions
    for name in names:
        out.append(f"\t{name},")
    out.append("\tGS_COUNT_V2")
    out.append("};")
    out.append("")
    
    # Obfuscation blob
    out.append(f"static const unsigned char gs_blob_v2[{len(blob)}] = {{")
    for i in range(0, len(blob), 12):
        line = "\t" + ", ".join(f"0x{b:02x}" for b in blob[i:i+12])
        out.append(line + ",")
    out.append("};")
    out.append("")
    
    # Offsets
    out.append("static const uint16_t gs_off_v2[GS_COUNT_V2] = {")
    out.append("\t" + ", ".join(str(o) for o in offs))
    out.append("};")
    out.append("")
    
    # Lengths
    out.append("static const uint16_t gs_len_v2[GS_COUNT_V2] = {")
    out.append("\t" + ", ".join(str(l) for l in lens))
    out.append("};")
    out.append("")
    
    # Obfuscation methods (for runtime deobfuscation)
    out.append("static const uint8_t gs_method_v2[GS_COUNT_V2] = {")
    out.append("\t" + ", ".join(str(m) for m in methods))
    out.append("};")
    out.append("")
    
    # Seed for deterministic deobfuscation
    seed_hex = "0x" + seed.hex()
    out.append(f"static const unsigned char gs_seed_v2[32] = {{")
    seed_bytes = [f"0x{b:02x}" for b in seed]
    for i in range(0, len(seed_bytes), 8):
        out.append("\t" + ", ".join(seed_bytes[i:i+8]) + ",")
    out.append("};")
    out.append("")
    
    # Deobfuscation function prototype
    out.append("// Deobfuscation function")
    out.append("const char *gs_decode_v2(enum gs_id_v2 id);")
    out.append("")
    
    out.append("#endif /* GUARD_STRINGS_V2_H */")
    
    sys.stdout.write("\n".join(out))
    return 0

if __name__ == "__main__":
    sys.exit(main())
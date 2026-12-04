/*
 * Enhanced string deobfuscation - Multi-layer decryption
 * 
 * This implements the same obfuscation layers as gen_guard_strings_v2.py
 * for runtime deobfuscation of strings.
 */

#include "guard_strings_v2.h"
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

// Static buffer for decoded strings (thread-unsafe but loader is single-threaded)
static char gs_decode_buf[1024];

// Deterministic RNG for reverse obfuscation
static uint32_t gs_rand_state = 0;

static uint32_t gs_rand_next(void) {
    // Simple LCG for deterministic sequence
    gs_rand_state = gs_rand_state * 1103515245 + 12345;
    return gs_rand_state;
}

static void gs_init_rng(void) {
    // Initialize RNG from seed
    uint32_t seed_val = 0;
    for (int i = 0; i < 32; i += 4) {
        seed_val ^= (gs_seed_v2[i] << 24) | (gs_seed_v2[i+1] << 16) | 
                   (gs_seed_v2[i+2] << 8) | gs_seed_v2[i+3];
    }
    gs_rand_state = seed_val;
}

// Layer 1 deobfuscation: reverse basic XOR
static void deobfuscate_layer1(uint8_t *data, size_t len, size_t offset) {
    for (size_t i = 0; i < len; i++) {
        data[i] ^= (0xA7 + (offset + i) * 13) & 0xFF;
    }
}

// Layer 2 deobfuscation based on method
static void deobfuscate_layer2(uint8_t *data, size_t len, uint8_t method) {
    if (method == 0) {
        // XOR with key derived from seed
        uint8_t key[32];
        for (int i = 0; i < 32; i++) {
            key[i] = gs_seed_v2[i] ^ (i * 0x37);
        }
        for (size_t i = 0; i < len; i++) {
            data[i] ^= key[i % 32];
        }
    } else if (method == 1) {
        // Reversed XOR pattern
        for (size_t i = 0; i < len; i++) {
            data[i] ^= (i * 0x5B + 0x9E) & 0xFF;
        }
    } else if (method == 2) {
        // Rotate then XOR
        for (size_t i = 0; i < len; i++) {
            uint8_t val = data[i] ^ ((i * 0x37) & 0xFF);
            data[i] = ((val << 4) | (val >> 4)) & 0xFF;
        }
    } else if (method == 3) {
        // ChaCha-like deobfuscation
        for (size_t i = 0; i < len; i += 4) {
            if (i + 4 > len) break;
            
            // Simplified quarter-round reverse
            uint8_t a = data[i], b = data[i+1], c = data[i+2], d = data[i+3];
            uint8_t k1 = gs_seed_v2[i % 32];
            uint8_t k2 = gs_seed_v2[(i+1) % 32];
            uint8_t k3 = gs_seed_v2[(i+2) % 32];
            uint8_t k4 = gs_seed_v2[(i+3) % 32];
            
            // Reverse quarter round
            for (int round = 0; round < 2; round++) {
                b = ((b >> 3) | (b << 5)) & 0xFF;
                b ^= c;
                c = (c - d) & 0xFF;
                d = ((d >> 4) | (d << 4)) & 0xFF;
                d ^= a;
                a = (a - b) & 0xFF;
            }
            
            // XOR with key
            data[i] = a ^ k1;
            data[i+1] = b ^ k2;
            data[i+2] = c ^ k3;
            data[i+3] = d ^ k4;
        }
    }
}

// Main deobfuscation function
const char *gs_decode_v2(enum gs_id_v2 id) {
    if (id >= GS_COUNT_V2) {
        return NULL;
    }
    
    // Initialize RNG on first call
    static int initialized = 0;
    if (!initialized) {
        gs_init_rng();
        initialized = 1;
    }
    
    uint16_t offset = gs_off_v2[id];
    uint16_t length = gs_len_v2[id];
    uint8_t method = gs_method_v2[id];
    
    if (length >= sizeof(gs_decode_buf)) {
        return NULL;
    }
    
    // Copy encrypted data to buffer
    for (int i = 0; i < length; i++) {
        gs_decode_buf[i] = gs_blob_v2[offset + i];
    }
    
    // Apply deobfuscation in reverse order
    deobfuscate_layer2((uint8_t *)gs_decode_buf, length, method);
    deobfuscate_layer1((uint8_t *)gs_decode_buf, length, offset);
    
    // Null terminate
    gs_decode_buf[length] = '\0';
    
    return gs_decode_buf;
}

// Helper function to get string length
size_t gs_decode_len_v2(enum gs_id_v2 id) {
    if (id >= GS_COUNT_V2) {
        return 0;
    }
    return gs_len_v2[id];
}

// Check if string contains debugger pattern (for runtime detection)
int gs_contains_debugger_v2(const char *str) {
    const char *patterns[] = {
        "frida", "gdb", "lldb", "strace", "idapro",
        "radare", "valgrind", "pin", "dtrace", NULL
    };
    
    for (int i = 0; patterns[i] != NULL; i++) {
        if (strstr(str, patterns[i]) != NULL) {
            return 1;
        }
    }
    return 0;
}

// Environment scrubbing function
void gs_scrub_env_v2(char **envp) {
    const char *sensitive_prefixes[] = {
        "ARGO_", "SUB_", "TG_", "TUNNEL_", "CF_", "BOT_", "SECRET_", "TOKEN_", "KEY_", NULL
    };
    
    for (char **env = envp; *env != NULL; env++) {
        for (int i = 0; sensitive_prefixes[i] != NULL; i++) {
            const char *prefix = sensitive_prefixes[i];
            size_t prefix_len = strlen(prefix);
            
            if (strncmp(*env, prefix, prefix_len) == 0) {
                // Overwrite with zeros
                memset(*env, 0, strlen(*env));
                // Replace with harmless value
                *env = "ENV_SCRUBBED=1";
                break;
            }
        }
    }
}

// VM detection function
int gs_detect_vm_v2(void) {
    // Check various VM indicators
    const char *vm_indicators[] = {
        "qemu", "kvm", "virtualbox", "vmware", "xen", "hypervisor",
        "docker", "lxc", "container", "podman", NULL
    };
    
    for (int i = 0; vm_indicators[i] != NULL; i++) {
        // In real implementation, would check /proc/cpuinfo, /sys/class/dmi, etc.
        // This is just a stub
        if (0) { // Placeholder for actual detection
            return 1;
        }
    }
    return 0;
}

// Anti-debugging check
int gs_check_debugger_v2(void) {
#ifdef __linux__
    // Check /proc/self/status for TracerPid
    FILE *f = fopen("/proc/self/status", "r");
    if (f) {
        char line[256];
        while (fgets(line, sizeof(line), f)) {
            if (strncmp(line, "TracerPid:", 10) == 0) {
                int tracer_pid = 0;
                sscanf(line + 10, "%d", &tracer_pid);
                fclose(f);
                return tracer_pid != 0;
            }
        }
        fclose(f);
    }
    
    // Check /proc/self/maps for debugger libraries
    f = fopen("/proc/self/maps", "r");
    if (f) {
        char line[512];
        const char *debugger_libs[] = {
            "frida", "gdb", "lldb", "radare", "ida", NULL
        };
        
        while (fgets(line, sizeof(line), f)) {
            for (int i = 0; debugger_libs[i] != NULL; i++) {
                if (strstr(line, debugger_libs[i]) != NULL) {
                    fclose(f);
                    return 1;
                }
            }
        }
        fclose(f);
    }
#endif
    
    return 0;
}
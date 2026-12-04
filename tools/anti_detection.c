/*
 * Enhanced anti-detection and runtime stealth module
 * 
 * Features:
 * 1. Advanced debugger detection
 * 2. VM/sandbox detection  
 * 3. Process masquerading
 * 4. Memory protection
 * 5. Environment sanitization
 * 6. Anti-hooking measures
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <dlfcn.h>
#include <elf.h>
#include <link.h>

#ifdef __linux__
#include <sys/personality.h>
#include <sys/auxv.h>
#include <sys/utsname.h>
#endif

// Detection results cache
static struct {
    int debugger_detected;
    int vm_detected;
    int sandbox_detected;
    int tracing_detected;
    int hooking_detected;
    int initialized;
} g_detection_cache = {0};

// Process masquerading
static const char *g_masquerade_names[] = {
    "nginx",
    "node",
    "python3", 
    "java",
    "postgres",
    "redis-server",
    "mysqld",
    "dockerd",
    NULL
};

// Anti-hooking detection
typedef struct {
    void *original_addr;
    void *hooked_addr;
    const char *function_name;
} hook_info;

// ============================================================================
// Debugger Detection
// ============================================================================

static int detect_ptrace(void) {
    // Try to ptrace ourselves - if fails, we're already being traced
    if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) == -1) {
        return 1;
    }
    ptrace(PTRACE_DETACH, 0, NULL, NULL);
    return 0;
}

static int detect_tracer_pid(void) {
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return 0;
    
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
    return 0;
}

static int detect_debugger_libs(void) {
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return 0;
    
    const char *debugger_patterns[] = {
        "frida",
        "gdb", 
        "lldb",
        "radare",
        "ida",
        "x64dbg",
        "ghidra",
        "linjector",
        "libinject",
        "debug",
        "trace",
        NULL
    };
    
    char line[512];
    int detected = 0;
    
    while (fgets(line, sizeof(line), f)) {
        for (int i = 0; debugger_patterns[i] != NULL; i++) {
            if (strstr(line, debugger_patterns[i]) != NULL) {
                detected = 1;
                break;
            }
        }
        if (detected) break;
    }
    
    fclose(f);
    return detected;
}

static int detect_breakpoints(void *addr, size_t len) {
    // Check for software breakpoints (0xCC / INT3)
    unsigned char *p = (unsigned char *)addr;
    for (size_t i = 0; i < len; i++) {
        if (p[i] == 0xCC) {
            return 1;
        }
    }
    return 0;
}

// ============================================================================
// VM/Sandbox Detection  
// ============================================================================

static int detect_vm_cpuinfo(void) {
    FILE *f = fopen("/proc/cpuinfo", "r");
    if (!f) return 0;
    
    const char *vm_indicators[] = {
        "hypervisor",
        "vmware", 
        "virtualbox",
        "qemu",
        "kvm",
        "xen",
        "bhyve",
        "parallels",
        "innotek",
        "bochs",
        NULL
    };
    
    char line[512];
    int detected = 0;
    
    while (fgets(line, sizeof(line), f)) {
        for (int i = 0; vm_indicators[i] != NULL; i++) {
            if (strcasestr(line, vm_indicators[i]) != NULL) {
                detected = 1;
                break;
            }
        }
        if (detected) break;
    }
    
    fclose(f);
    return detected;
}

static int detect_vm_dmi(void) {
    const char *dmi_paths[] = {
        "/sys/class/dmi/id/product_name",
        "/sys/class/dmi/id/sys_vendor",
        "/sys/class/dmi/id/board_vendor",
        "/sys/class/dmi/id/bios_vendor",
        NULL
    };
    
    const char *vm_products[] = {
        "vmware",
        "virtualbox", 
        "qemu",
        "kvm",
        "xen",
        "parallels",
        "bochs",
        NULL
    };
    
    for (int i = 0; dmi_paths[i] != NULL; i++) {
        FILE *f = fopen(dmi_paths[i], "r");
        if (!f) continue;
        
        char buffer[256];
        if (fgets(buffer, sizeof(buffer), f)) {
            for (int j = 0; vm_products[j] != NULL; j++) {
                if (strcasestr(buffer, vm_products[j]) != NULL) {
                    fclose(f);
                    return 1;
                }
            }
        }
        fclose(f);
    }
    
    return 0;
}

static int detect_sandbox(void) {
    // Check for low resources (sandbox indicators)
    struct rlimit rlim;
    
    // Check low memory limit
    if (getrlimit(RLIMIT_AS, &rlim) == 0) {
        if (rlim.rlim_cur < 256 * 1024 * 1024) { // < 256MB
            return 1;
        }
    }
    
    // Check low CPU time limit
    if (getrlimit(RLIMIT_CPU, &rlim) == 0) {
        if (rlim.rlim_cur < 60) { // < 60 seconds
            return 1;
        }
    }
    
    // Check for container/cgroup
    if (access("/.dockerenv", F_OK) == 0) {
        return 1;
    }
    
    FILE *f = fopen("/proc/1/cgroup", "r");
    if (f) {
        char line[256];
        while (fgets(line, sizeof(line), f)) {
            if (strstr(line, "docker") || strstr(line, "kubepods")) {
                fclose(f);
                return 1;
            }
        }
        fclose(f);
    }
    
    return 0;
}

// ============================================================================
// Process Masquerading
// ============================================================================

static void masquerade_process_name(void) {
#ifdef __linux__
    // Choose random masquerade name
    int count = 0;
    while (g_masquerade_names[count] != NULL) count++;
    
    if (count > 0) {
        int idx = (int)((unsigned long)getpid() % count);
        prctl(PR_SET_NAME, (unsigned long)g_masquerade_names[idx], 0, 0, 0);
        
        // Also set comm (visible in /proc/self/comm)
        char comm_path[64];
        snprintf(comm_path, sizeof(comm_path), "/proc/self/comm");
        int fd = open(comm_path, O_WRONLY);
        if (fd >= 0) {
            write(fd, g_masquerade_names[idx], strlen(g_masquerade_names[idx]));
            close(fd);
        }
    }
#endif
}

static void clean_argv(int argc, char **argv) {
    // Overwrite argv with harmless values
    if (argc > 0 && argv[0]) {
        strcpy(argv[0], "bash");
    }
    if (argc > 1 && argv[1]) {
        strcpy(argv[1], "-c");
    }
    for (int i = 2; i < argc && argv[i]; i++) {
        memset(argv[i], 0, strlen(argv[i]));
    }
}

// ============================================================================
// Memory Protection
// ============================================================================

static void protect_memory_regions(void) {
#ifdef __linux__
    // Make code segment read-only
    mprotect((void*)0x400000, 0x1000, PROT_READ);
    
    // Disable core dumps
    struct rlimit rlim = {0, 0};
    setrlimit(RLIMIT_CORE, &rlim);
    
    // Set process as non-dumpable
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
}

static void sanitize_environment(void) {
    // Clean sensitive environment variables
    const char *sensitive_vars[] = {
        "ARGO_AUTH",
        "SUB_TOKEN", 
        "TG_BOT_TOKEN",
        "TUNNEL_TOKEN",
        "CF_TOKEN",
        "SECRET_KEY",
        "PRIVATE_KEY",
        "API_KEY",
        "ACCESS_KEY",
        "TOKEN",
        "PASSWORD",
        NULL
    };
    
    for (int i = 0; sensitive_vars[i] != NULL; i++) {
        char *val = getenv(sensitive_vars[i]);
        if (val) {
            // Overwrite in memory if possible
            size_t len = strlen(val);
            memset(val, 'X', len);
            unsetenv(sensitive_vars[i]);
        }
    }
}

// ============================================================================
// Anti-Hooking Detection
// ============================================================================

static int detect_plt_hooking(const char *func_name) {
    // Check PLT/GOT hooks by comparing addresses
    void *libc_handle = dlopen("libc.so.6", RTLD_LAZY | RTLD_NOLOAD);
    if (!libc_handle) return 0;
    
    void *original_addr = dlsym(RTLD_NEXT, func_name);
    void *direct_addr = dlsym(libc_handle, func_name);
    
    dlclose(libc_handle);
    
    // If addresses differ, likely hooked
    return (original_addr != direct_addr);
}

static int detect_inline_hooking(void *func_addr) {
    // Check for jump instructions at function start
    unsigned char *code = (unsigned char *)func_addr;
    
    // Look for JMP (0xE9) or CALL (0xE8) instructions
    if (code[0] == 0xE9 || code[0] == 0xE8) {
        return 1;
    }
    
    // Check for push/ret combination (common hooking technique)
    if (code[0] == 0x68 && code[5] == 0xC3) { // push + ret
        return 1;
    }
    
    return 0;
}

// ============================================================================
// API Functions
// ============================================================================

void anti_detection_init(void) {
    if (g_detection_cache.initialized) return;
    
    // Run all detection checks
    g_detection_cache.debugger_detected = 
        detect_ptrace() || 
        detect_tracer_pid() || 
        detect_debugger_libs();
    
    g_detection_cache.vm_detected = 
        detect_vm_cpuinfo() || 
        detect_vm_dmi();
    
    g_detection_cache.sandbox_detected = 
        detect_sandbox();
    
    g_detection_cache.tracing_detected = 
        detect_breakpoints((void*)anti_detection_init, 100);
    
    g_detection_cache.hooking_detected =
        detect_plt_hooking("malloc") ||
        detect_plt_hooking("free") ||
        detect_inline_hooking((void*)malloc);
    
    // Apply protection measures
    if (!g_detection_cache.debugger_detected) {
        masquerade_process_name();
        protect_memory_regions();
    }
    
    sanitize_environment();
    
    g_detection_cache.initialized = 1;
}

int anti_detection_check_debugger(void) {
    if (!g_detection_cache.initialized) {
        anti_detection_init();
    }
    return g_detection_cache.debugger_detected;
}

int anti_detection_check_vm(void) {
    if (!g_detection_cache.initialized) {
        anti_detection_init();
    }
    return g_detection_cache.vm_detected;
}

int anti_detection_check_sandbox(void) {
    if (!g_detection_cache.initialized) {
        anti_detection_init();
    }
    return g_detection_cache.sandbox_detected;
}

void anti_detection_cleanup(void) {
    // Final cleanup - overwrite sensitive data
    memset(&g_detection_cache, 0, sizeof(g_detection_cache));
    
    // Force memory zeroing
    asm volatile("" : : "r"(&g_detection_cache) : "memory");
}

// ============================================================================
// Self-Protection Functions
// ============================================================================

void anti_detection_self_protect(void) {
#ifdef __linux__
    // Make this code segment read-only
    mprotect((void*)((unsigned long)anti_detection_self_protect & ~4095), 
             4096, PROT_READ | PROT_EXEC);
#endif
}

int anti_detection_is_safe_to_run(void) {
    if (!g_detection_cache.initialized) {
        anti_detection_init();
    }
    
    // Don't run in debugger or VM if possible
    if (g_detection_cache.debugger_detected) {
        return 0;
    }
    
    // Allow running in VM but with caution
    if (g_detection_cache.vm_detected && g_detection_cache.sandbox_detected) {
        return 0; // Likely analysis sandbox
    }
    
    return 1;
}

// ============================================================================
// Stealth Operations
// ============================================================================

void anti_detection_stealth_mode(void) {
    // Reduce process visibility
#ifdef __linux__
    // Hide from /proc
    prctl(PR_SET_MM, PR_SET_MM_EXE_FILE, -1, 0, 0);
    
    // Remove memory mappings visibility
    char maps_path[64];
    snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", getpid());
    int fd = open(maps_path, O_RDONLY);
    if (fd >= 0) {
        // Attempt to hide by replacing with zeros
        struct stat st;
        if (fstat(fd, &st) == 0) {
            void *addr = mmap(NULL, st.st_size, PROT_WRITE, MAP_PRIVATE, fd, 0);
            if (addr != MAP_FAILED) {
                memset(addr, 0, st.st_size);
                munmap(addr, st.st_size);
            }
        }
        close(fd);
    }
#endif
}

// ============================================================================
// Debugging Interface (disabled in production)
// ============================================================================

void anti_detection_dump_status(void) {
    // Only compile in debug builds
#ifdef DEBUG_BUILD
    printf("=== Anti-Detection Status ===\n");
    printf("Debugger detected: %d\n", g_detection_cache.debugger_detected);
    printf("VM detected: %d\n", g_detection_cache.vm_detected);
    printf("Sandbox detected: %d\n", g_detection_cache.sandbox_detected);
    printf("Tracing detected: %d\n", g_detection_cache.tracing_detected);
    printf("Hooking detected: %d\n", g_detection_cache.hooking_detected);
    printf("=============================\n");
#endif
}
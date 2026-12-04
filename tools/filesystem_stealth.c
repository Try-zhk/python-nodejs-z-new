/*
 * Enhanced filesystem stealth and configuration hiding
 * 
 * Features:
 * 1. Encrypted configuration storage
 * 2. Filesystem obfuscation
 * 3. Runtime file hiding
 * 4. Secure temporary files
 * 5. Anti-forensic measures
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <dirent.h>
#include <errno.h>
#include <time.h>
#include <pwd.h>
#include <grp.h>

// Configuration encryption
#define CONFIG_MAGIC 0x4C525433  // "LRT3"
#define CONFIG_VERSION 2
#define CONFIG_KEY_SIZE 32
#define CONFIG_IV_SIZE 12
#define CONFIG_TAG_SIZE 16

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t reserved;
    uint8_t iv[CONFIG_IV_SIZE];
    uint8_t tag[CONFIG_TAG_SIZE];
    size_t cipher_len;
    // cipher data follows
} config_header;

// Filesystem stealth modes
typedef enum {
    STEALTH_MODE_NORMAL = 0,
    STEALTH_MODE_HIDDEN = 1,
    STEALTH_MODE_OBFUSCATED = 2,
    STEALTH_MODE_EPHEMERAL = 3
} stealth_mode_t;

// Global stealth configuration
static struct {
    stealth_mode_t mode;
    char *runtime_dir;
    char *config_path;
    uint8_t config_key[CONFIG_KEY_SIZE];
    int initialized;
} g_stealth = {0};

// ============================================================================
// Key Management
// ============================================================================

static void derive_key(uint8_t *key, size_t key_len, const char *seed, size_t seed_len) {
    // Deterministic key derivation from seed
    uint8_t hash[64];
    size_t hash_len = 0;
    
    // Simple PBKDF2-like derivation
    for (size_t i = 0; i < 10000 && hash_len < key_len; i++) {
        uint8_t buffer[256];
        size_t buffer_len = snprintf((char*)buffer, sizeof(buffer), 
                                    "%s:%zu:%zu", seed, i, seed_len);
        
        // In production, use proper crypto library
        // This is simplified for example
        for (size_t j = 0; j < buffer_len && hash_len < key_len; j++) {
            key[hash_len++] = buffer[j] ^ (i * 0x9E3779B1 + j * 0x85EBCA6B);
        }
    }
}

static void generate_random_key(uint8_t *key, size_t key_len) {
    // Generate random key from system entropy
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        read(fd, key, key_len);
        close(fd);
    } else {
        // Fallback: use time-based seed
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        derive_key(key, key_len, (char*)&ts, sizeof(ts));
    }
}

// ============================================================================
// Configuration Encryption/Decryption
// ============================================================================

static int encrypt_config(const uint8_t *plaintext, size_t plain_len,
                         uint8_t *ciphertext, size_t *cipher_len,
                         const uint8_t *key, const uint8_t *iv,
                         uint8_t *tag) {
    // In production, use proper AES-GCM implementation
    // This is simplified example
    
    if (*cipher_len < plain_len + CONFIG_IV_SIZE + CONFIG_TAG_SIZE) {
        return -1;
    }
    
    // XOR encryption (simplified - use proper crypto in production)
    for (size_t i = 0; i < plain_len; i++) {
        ciphertext[i] = plaintext[i] ^ key[i % CONFIG_KEY_SIZE] ^ iv[i % CONFIG_IV_SIZE];
    }
    
    // Generate simple tag (simplified)
    uint8_t tag_seed[CONFIG_TAG_SIZE] = {0};
    for (size_t i = 0; i < plain_len && i < CONFIG_TAG_SIZE; i++) {
        tag_seed[i] = plaintext[i] ^ key[i] ^ iv[i];
    }
    
    memcpy(tag, tag_seed, CONFIG_TAG_SIZE);
    *cipher_len = plain_len;
    
    return 0;
}

static int decrypt_config(const uint8_t *ciphertext, size_t cipher_len,
                         uint8_t *plaintext, size_t *plain_len,
                         const uint8_t *key, const uint8_t *iv,
                         const uint8_t *tag) {
    // XOR decryption (simplified)
    for (size_t i = 0; i < cipher_len; i++) {
        plaintext[i] = ciphertext[i] ^ key[i % CONFIG_KEY_SIZE] ^ iv[i % CONFIG_IV_SIZE];
    }
    
    // Verify tag (simplified)
    uint8_t computed_tag[CONFIG_TAG_SIZE] = {0};
    for (size_t i = 0; i < cipher_len && i < CONFIG_TAG_SIZE; i++) {
        computed_tag[i] = plaintext[i] ^ key[i] ^ iv[i];
    }
    
    // Simple tag comparison
    for (int i = 0; i < CONFIG_TAG_SIZE; i++) {
        if (computed_tag[i] != tag[i]) {
            return -1; // Authentication failed
        }
    }
    
    *plain_len = cipher_len;
    return 0;
}

// ============================================================================
// Filesystem Obfuscation
// ============================================================================

static char *obfuscate_path(const char *original) {
    // Generate obfuscated path name
    static char obfuscated[256];
    uint8_t hash[32] = {0};
    
    // Simple hash of original path
    for (size_t i = 0; original[i] != '\0' && i < sizeof(hash); i++) {
        hash[i % sizeof(hash)] ^= original[i];
    }
    
    // Convert to hex filename
    snprintf(obfuscated, sizeof(obfuscated), ".%02x%02x%02x%02x%02x%02x%02x%02x",
            hash[0], hash[1], hash[2], hash[3], 
            hash[4], hash[5], hash[6], hash[7]);
    
    return obfuscated;
}

static int create_stealth_directory(const char *base_path) {
    char path[512];
    
    // Create with restrictive permissions
    if (mkdir(base_path, 0700) != 0 && errno != EEXIST) {
        return -1;
    }
    
    // Hide directory (prefix with dot)
    snprintf(path, sizeof(path), "%s/.stealth", base_path);
    if (mkdir(path, 0700) != 0 && errno != EEXIST) {
        return -1;
    }
    
    // Create subdirectories for different purposes
    const char *subdirs[] = {
        "/config",
        "/cache", 
        "/temp",
        "/logs",
        NULL
    };
    
    for (int i = 0; subdirs[i] != NULL; i++) {
        snprintf(path, sizeof(path), "%s/.stealth%s", base_path, subdirs[i]);
        if (mkdir(path, 0700) != 0 && errno != EEXIST) {
            return -1;
        }
        
        // Hide with .nomedia files
        snprintf(path, sizeof(path), "%s/.stealth%s/.nomedia", base_path, subdirs[i]);
        int fd = open(path, O_CREAT | O_WRONLY, 0600);
        if (fd >= 0) close(fd);
    }
    
    return 0;
}

// ============================================================================
// File Hiding and Protection
// ============================================================================

static int hide_file(const char *path) {
    // Add dot prefix to hide file
    char hidden_path[512];
    const char *filename = strrchr(path, '/');
    if (!filename) filename = path;
    else filename++;
    
    char dir_path[512];
    strncpy(dir_path, path, filename - path);
    dir_path[filename - path] = '\0';
    
    snprintf(hidden_path, sizeof(hidden_path), "%s/.%s", dir_path, filename);
    
    if (rename(path, hidden_path) != 0) {
        return -1;
    }
    
    // Set restrictive permissions
    chmod(hidden_path, 0600);
    
    // Set modification time to past
    struct timespec times[2];
    times[0].tv_sec = 946684800; // 2000-01-01
    times[0].tv_nsec = 0;
    times[1] = times[0];
    utimensat(AT_FDCWD, hidden_path, times, 0);
    
    return 0;
}

static int protect_file(const char *path) {
    struct stat st;
    
    if (stat(path, &st) != 0) {
        return -1;
    }
    
    // Set restrictive permissions
    chmod(path, 0600);
    
    // Set immutable flag if available
#ifdef __linux__
    int attr = 0;
    ioctl(open(path, O_RDONLY), FS_IOC_GETFLAGS, &attr);
    attr |= FS_IMMUTABLE_FL;
    ioctl(open(path, O_RDONLY), FS_IOC_SETFLAGS, &attr);
#endif
    
    return 0;
}

static int create_ephemeral_file(const char *path, const void *data, size_t len) {
    // Create file in RAM if possible
    char ram_path[512];
    
    // Try /dev/shm first
    snprintf(ram_path, sizeof(ram_path), "/dev/shm/.%lx", (unsigned long)getpid() ^ time(NULL));
    
    int fd = open(ram_path, O_CREAT | O_RDWR | O_EXCL, 0600);
    if (fd < 0) {
        // Fallback to regular file
        fd = open(path, O_CREAT | O_RDWR | O_EXCL, 0600);
        if (fd < 0) return -1;
    } else {
        // RAM file created, create symlink
        unlink(path);
        symlink(ram_path, path);
    }
    
    if (data && len > 0) {
        write(fd, data, len);
    }
    
    close(fd);
    return 0;
}

// ============================================================================
// Anti-Forensic Measures
// ============================================================================

static void shred_file(const char *path) {
    // Overwrite file multiple times before deletion
    struct stat st;
    if (stat(path, &st) != 0) return;
    
    int fd = open(path, O_RDWR);
    if (fd < 0) return;
    
    size_t size = st.st_size;
    void *map = mmap(NULL, size, PROT_WRITE, MAP_SHARED, fd, 0);
    
    if (map != MAP_FAILED) {
        // Multiple overwrite passes
        for (int pass = 0; pass < 3; pass++) {
            // Pattern varies each pass
            uint8_t pattern = 0xFF ^ pass;
            memset(map, pattern, size);
            msync(map, size, MS_SYNC);
        }
        munmap(map, size);
    }
    
    close(fd);
    unlink(path);
}

static void clean_directory(const char *dir_path) {
    DIR *dir = opendir(dir_path);
    if (!dir) return;
    
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        
        char full_path[512];
        snprintf(full_path, sizeof(full_path), "%s/%s", dir_path, entry->d_name);
        
        struct stat st;
        if (stat(full_path, &st) == 0) {
            if (S_ISDIR(st.st_mode)) {
                clean_directory(full_path);
                rmdir(full_path);
            } else {
                shred_file(full_path);
            }
        }
    }
    
    closedir(dir);
}

// ============================================================================
// Configuration Management
// ============================================================================

static int save_encrypted_config(const char *path, const char *config, size_t config_len) {
    uint8_t key[CONFIG_KEY_SIZE];
    uint8_t iv[CONFIG_IV_SIZE];
    uint8_t tag[CONFIG_TAG_SIZE];
    uint8_t ciphertext[8192];
    size_t cipher_len = sizeof(ciphertext);
    
    generate_random_key(key, sizeof(key));
    generate_random_key(iv, sizeof(iv));
    
    if (encrypt_config((uint8_t*)config, config_len, ciphertext, &cipher_len, key, iv, tag) != 0) {
        return -1;
    }
    
    // Write encrypted config
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (fd < 0) return -1;
    
    config_header header = {
        .magic = CONFIG_MAGIC,
        .version = CONFIG_VERSION,
        .reserved = 0
    };
    memcpy(header.iv, iv, sizeof(iv));
    memcpy(header.tag, tag, sizeof(tag));
    header.cipher_len = cipher_len;
    
    write(fd, &header, sizeof(header));
    write(fd, ciphertext, cipher_len);
    
    close(fd);
    
    // Store key separately (in production, use secure key storage)
    char key_path[512];
    snprintf(key_path, sizeof(key_path), "%s.key", path);
    fd = open(key_path, O_CREAT | O_WRONLY | O_TRUNC, 0400);
    if (fd >= 0) {
        write(fd, key, sizeof(key));
        close(fd);
    }
    
    return 0;
}

static char *load_encrypted_config(const char *path, size_t *config_len) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;
    
    config_header header;
    if (read(fd, &header, sizeof(header)) != sizeof(header) ||
        header.magic != CONFIG_MAGIC ||
        header.version != CONFIG_VERSION) {
        close(fd);
        return NULL;
    }
    
    uint8_t *ciphertext = malloc(header.cipher_len);
    if (!ciphertext || read(fd, ciphertext, header.cipher_len) != (ssize_t)header.cipher_len) {
        free(ciphertext);
        close(fd);
        return NULL;
    }
    close(fd);
    
    // Load key
    char key_path[512];
    snprintf(key_path, sizeof(key_path), "%s.key", path);
    fd = open(key_path, O_RDONLY);
    if (fd < 0) {
        free(ciphertext);
        return NULL;
    }
    
    uint8_t key[CONFIG_KEY_SIZE];
    if (read(fd, key, sizeof(key)) != sizeof(key)) {
        free(ciphertext);
        close(fd);
        return NULL;
    }
    close(fd);
    
    // Decrypt
    uint8_t *plaintext = malloc(header.cipher_len);
    size_t plain_len = header.cipher_len;
    
    if (decrypt_config(ciphertext, header.cipher_len, plaintext, &plain_len, 
                      key, header.iv, header.tag) != 0) {
        free(ciphertext);
        free(plaintext);
        return NULL;
    }
    
    free(ciphertext);
    *config_len = plain_len;
    return (char*)plaintext;
}

// ============================================================================
// Public API
// ============================================================================

int filesystem_stealth_init(stealth_mode_t mode, const char *base_dir) {
    if (g_stealth.initialized) return 0;
    
    g_stealth.mode = mode;
    g_stealth.runtime_dir = strdup(base_dir ? base_dir : ".");
    
    // Create stealth directory structure
    if (create_stealth_directory(g_stealth.runtime_dir) != 0) {
        return -1;
    }
    
    // Generate config key
    generate_random_key(g_stealth.config_key, sizeof(g_stealth.config_key));
    
    g_stealth.initialized = 1;
    return 0;
}

void filesystem_stealth_cleanup(void) {
    if (!g_stealth.initialized) return;
    
    // Clean up temporary files
    char temp_dir[512];
    snprintf(temp_dir, sizeof(temp_dir), "%s/.stealth/temp", g_stealth.runtime_dir);
    clean_directory(temp_dir);
    
    // Shred sensitive files
    if (g_stealth.config_path) {
        shred_file(g_stealth.config_path);
        
        char key_path[512];
        snprintf(key_path, sizeof(key_path), "%s.key", g_stealth.config_path);
        shred_file(key_path);
    }
    
    free(g_stealth.runtime_dir);
    free(g_stealth.config_path);
    memset(&g_stealth, 0, sizeof(g_stealth));
}

int filesystem_stealth_save_config(const char *name, const char *config, size_t config_len) {
    if (!g_stealth.initialized) return -1;
    
    char config_path[512];
    snprintf(config_path, sizeof(config_path), "%s/.stealth/config/%s.enc", 
            g_stealth.runtime_dir, name);
    
    int result = save_encrypted_config(config_path, config, config_len);
    if (result == 0) {
        free(g_stealth.config_path);
        g_stealth.config_path = strdup(config_path);
    }
    
    return result;
}

char *filesystem_stealth_load_config(const char *name, size_t *config_len) {
    if (!g_stealth.initialized) return NULL;
    
    char config_path[512];
    snprintf(config_path, sizeof(config_path), "%s/.stealth/config/%s.enc", 
            g_stealth.runtime_dir, name);
    
    char *config = load_encrypted_config(config_path, config_len);
    if (config) {
        free(g_stealth.config_path);
        g_stealth.config_path = strdup(config_path);
    }
    
    return config;
}

int filesystem_stealth_hide_path(const char *path) {
    if (!g_stealth.initialized) return -1;
    
    switch (g_stealth.mode) {
        case STEALTH_MODE_HIDDEN:
            return hide_file(path);
        case STEALTH_MODE_OBFUSCATED:
            return hide_file(path);
        case STEALTH_MODE_EPHEMERAL:
            shred_file(path);
            return 0;
        default:
            return protect_file(path);
    }
}

void filesystem_stealth_enable_ephemeral_mode(void) {
    g_stealth.mode = STEALTH_MODE_EPHEMERAL;
}

const char *filesystem_stealth_get_mode_name(void) {
    switch (g_stealth.mode) {
        case STEALTH_MODE_NORMAL: return "normal";
        case STEALTH_MODE_HIDDEN: return "hidden";
        case STEALTH_MODE_OBFUSCATED: return "obfuscated";
        case STEALTH_MODE_EPHEMERAL: return "ephemeral";
        default: return "unknown";
    }
}
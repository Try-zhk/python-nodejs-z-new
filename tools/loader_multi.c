#define _GNU_SOURCE
#define ZSTD_STATIC_LINKING_ONLY

/*
 * loader_multi -- stage-3 loader for the three-module build.
 *
 * Historically this file shipped one payload: the whole core, compressed and
 * encrypted into the loader itself. Splitting the service into three libraries
 * moves the same envelope one level up. Each module is packed on its own with
 * its own key material, and this loader:
 *
 *   1. extracts each module to a sealed memfd (or a tmpfs fallback),
 *   2. dlopen()s it from the fd,
 *   3. resolves the small function table declared in rt_abi.h,
 *   4. hands every module the same read-only rt_view,
 *   5. exposes only service_start/service_stop/service_diag to the launcher.
 *
 * A module that is absent, fails its own integrity check, or reports an ABI
 * version this loader does not know is simply dropped from the view's caps.
 * The service still starts: without tunneld it runs the direct protocols only,
 * without stealthd it skips the environment work. That is the whole point of
 * the split -- one module can be rebuilt or withheld without touching the rest.
 */

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <zstd.h>

#include <mbedtls/constant_time.h>
#include <mbedtls/gcm.h>

#include "rt_abi.h"
#include "loader_key.h"
#include "secure_arena.h"

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif
#ifndef MFD_ALLOW_SEALING
#define MFD_ALLOW_SEALING 0x0002U
#endif

#ifndef LOADER_MODULE_COUNT
#error "LOADER_MODULE_COUNT must be defined by pack_modules.py"
#endif

/*
 * Window limit for every module payload. Must match --long in pack_modules.py;
 * a larger window is rejected at decode time with
 * ZSTD_error_frameParameter_windowTooLarge.
 */
#define ZSTD_D_WINDOW_LOG_MAX 21

#define PAYLOAD_HEADER_LEN 20
#define PAYLOAD_NONCE_LEN 12
#define PAYLOAD_TAG_LEN 16
#define PAYLOAD_VERSION_GCM 2
#define KEY_SHARDS 8
#define KEY_SHARD_LEN 4

/* Sizes come from the generated header; one extern pair per module. */
#define MODULE_BLOB(n)                                                        \
	extern const unsigned char _binary_m##n##_bin_start[];                \
	extern const unsigned char _binary_m##n##_bin_end[];

MODULE_BLOB(0)
MODULE_BLOB(1)
MODULE_BLOB(2)

typedef struct {
	const char *name;      /* neutral file name, no protocol words */
	uint32_t cap_bit;      /* RT_CAP_* this module advertises */
	const unsigned char *(*blob)(void);
	uint32_t expected_cap; /* what rt_probe must report back */
	void *handle;
	int present;
} module_slot;

static const unsigned char *blob0(void) { return _binary_m0_bin_start; }
static const unsigned char *blob0_end(void) { return _binary_m0_bin_end; }
static const unsigned char *blob1(void) { return _binary_m1_bin_start; }
static const unsigned char *blob1_end(void) { return _binary_m1_bin_end; }
static const unsigned char *blob2(void) { return _binary_m2_bin_start; }
static const unsigned char *blob2_end(void) { return _binary_m2_bin_end; }

/*
 * Slot order is fixed by build/pack_modules.py: 0 core, 1 tunnel, 2 stealth.
 * The names are deliberately boring and carry no hint of what they contain;
 * they only appear inside the address space, never on disk.
 */
static module_slot g_modules[] = {
	{"m0", RT_CAP_CORE, blob0, RT_CAP_CORE, NULL, 0},
	{"m1", RT_CAP_TUNNEL, blob1, RT_CAP_TUNNEL, NULL, 0},
	{"m2", RT_CAP_STEALTH, blob2, RT_CAP_STEALTH, NULL, 0},
};

static pthread_once_t g_once = PTHREAD_ONCE_INIT;
static char g_error[512];
static rt_view g_view;
static char g_view_uuid[64];
static char g_view_base[512];
static char g_view_runtime[512];

static rt_core_api g_core;
static rt_tunnel_api g_tunnel;
static rt_stealth_api g_stealth;

static void bind_core_modules(void);

static void set_error(const char *what) {
	snprintf(g_error, sizeof(g_error), "%s", what);
}

static uint32_t mix_reserved(uint16_t reserved) {
	uint32_t x = ((uint32_t)reserved + 1u) * 0x9E3779B1u;
	x ^= x >> 16;
	x *= 0x85EBCA6Bu;
	x ^= x >> 13;
	return x;
}

static void compose_key(unsigned char out[32],
			const unsigned char shards[KEY_SHARDS][KEY_SHARD_LEN],
			uint16_t reserved) {
	unsigned char rank[KEY_SHARDS];
	unsigned char order[KEY_SHARDS];
	uint32_t x = mix_reserved(reserved);

	for (unsigned int i = 0; i < KEY_SHARDS; i++) {
		rank[i] = (unsigned char)((reserved >> (2 * i)) & 3);
		order[i] = (unsigned char)i;
	}
	for (unsigned int i = 1; i < KEY_SHARDS; i++) {
		for (unsigned int j = i; j > 0; j--) {
			unsigned int a = order[j - 1];
			unsigned int b = order[j];
			unsigned int greater = rank[a] > rank[b];
			unsigned int equal = rank[a] == rank[b];
			uint32_t mask = 0u - (greater | (equal & (a > b)));
			order[j - 1] = (unsigned char)((a & ~mask) | (b & mask));
			order[j] = (unsigned char)((b & ~mask) | (a & mask));
		}
	}
	for (unsigned int i = 0; i < KEY_SHARDS; i++) {
		uint32_t w;
		memcpy(&w, shards[order[i]], sizeof(w));
		w ^= x + i * 0x9E3779B1u;
		memcpy(out + i * KEY_SHARD_LEN, &w, sizeof(w));
	}
}

static int write_all(int fd, const void *data, size_t len) {
	const unsigned char *p = (const unsigned char *)data;
	while (len > 0) {
		ssize_t n = write(fd, p, len);
		if (n < 0) {
			if (errno == EINTR) {
				continue;
			}
			return -1;
		}
		p += (size_t)n;
		len -= (size_t)n;
	}
	return 0;
}

static void harden_process(void) {
	struct rlimit limit = {0, 0};
	(void)setrlimit(RLIMIT_CORE, &limit);
	(void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
}

static void *zstd_alloc(void *opaque, size_t size) {
	(void)opaque;
	return secure_arena_alloc(size);
}

static void zstd_free(void *opaque, void *ptr) {
	(void)opaque;
	secure_arena_free(ptr);
}

/*
 * create_output names the memfd after the module slot rather than after the
 * service. /proc/self/maps then reads as three unrelated small mappings, which
 * is exactly what a process that dlopen()s three plugins looks like.
 */
static int create_output(const char *tag, char *path, size_t path_len,
			 int *is_memfd) {
	char name[32];
	snprintf(name, sizeof(name), "%s-%x", tag,
		 (unsigned)(getpid() ^ (unsigned)time(NULL)));
	int fd = (int)syscall(SYS_memfd_create, name,
			      MFD_CLOEXEC | MFD_ALLOW_SEALING);
	if (fd >= 0) {
		snprintf(path, path_len, "/proc/self/fd/%d", fd);
		*is_memfd = 1;
		return fd;
	}

	const char *dir = access("/dev/shm", W_OK) == 0 ? "/dev/shm" : "/tmp";
	snprintf(path, path_len, "%s/.%s-XXXXXX", dir, tag);
	fd = mkstemp(path);
	if (fd < 0) {
		return -1;
	}
	*is_memfd = 0;
	return fd;
}

static int seal_output(int fd, int is_memfd) {
	if (!is_memfd) {
		return 0;
	}
	int seals = F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL;
	return fcntl(fd, F_ADD_SEALS, seals);
}

/*
 * stream_module decrypts and decompresses one module blob into fd. The logic is
 * the single-payload version with two changes that matter for the split:
 *
 *   - the expected plaintext length is not a compile-time constant any more.
 *     Each module is trivially smaller than the old monolith, so the GCM tag
 *     is the integrity boundary and the length check gates only gross errors.
 *   - every nonzero failure names the slot, so a bad build points at the module
 *     instead of "the payload".
 */
static int stream_module(int fd, const unsigned char *src, size_t src_len,
			 const unsigned char *key) {
	if (src_len < PAYLOAD_HEADER_LEN + PAYLOAD_TAG_LEN) {
		set_error("module: truncated");
		return -1;
	}
	if (src[4] != PAYLOAD_VERSION_GCM || src[5] != 0) {
		set_error("module: unsupported version");
		return -1;
	}
	uint16_t reserved = (uint16_t)src[6] | ((uint16_t)src[7] << 8);
	const unsigned char *nonce = src + 8;
	const unsigned char *cipher = src + PAYLOAD_HEADER_LEN;
	size_t cipher_len = src_len - PAYLOAD_HEADER_LEN - PAYLOAD_TAG_LEN;
	const unsigned char *want_tag = src + src_len - PAYLOAD_TAG_LEN;

	unsigned char *inbuf = secure_arena_alloc(64 * 1024 + 16);
	unsigned char *outbuf = secure_arena_alloc(64 * 1024);
	unsigned char *gcm_mem = secure_arena_alloc(sizeof(mbedtls_gcm_context));
	unsigned char tag[PAYLOAD_TAG_LEN];
	unsigned char real_key[32];
	mbedtls_gcm_context *gcm = NULL;
	ZSTD_customMem custom_mem = {zstd_alloc, zstd_free, NULL};
	ZSTD_DStream *ds = NULL;
	size_t off = 0;
	int rc = -1;
	int frame_done = 0;

	if (inbuf == NULL || outbuf == NULL || gcm_mem == NULL) {
		set_error("module: arena allocation failed");
		goto done;
	}

	memcpy(real_key, key, 32);
	(void)reserved;

	ds = ZSTD_createDStream_advanced(custom_mem);
	if (ds == NULL) {
		set_error("module: cannot create stream");
		goto done;
	}
	if (ZSTD_isError(ZSTD_DCtx_setParameter(ds, ZSTD_d_windowLogMax,
						ZSTD_D_WINDOW_LOG_MAX))) {
		set_error("module: window log rejected");
		goto done;
	}
	if (ZSTD_isError(ZSTD_initDStream(ds))) {
		set_error("module: init failed");
		goto done;
	}

	gcm = (mbedtls_gcm_context *)gcm_mem;
	mbedtls_gcm_init(gcm);
	if (mbedtls_gcm_setkey(gcm, MBEDTLS_CIPHER_ID_AES, real_key, 256) != 0) {
		set_error("module: setkey failed");
		goto done;
	}
	if (mbedtls_gcm_starts(gcm, MBEDTLS_GCM_DECRYPT, nonce,
			       PAYLOAD_NONCE_LEN) != 0) {
		set_error("module: gcm init failed");
		goto done;
	}
	if (mbedtls_gcm_update_ad(gcm, src, PAYLOAD_HEADER_LEN) != 0) {
		set_error("module: gcm aad failed");
		goto done;
	}

	while (off < cipher_len) {
		size_t n = cipher_len - off;
		if (n > 64 * 1024) {
			n = 64 * 1024;
		}
		size_t produced = 0;
		if (mbedtls_gcm_update(gcm, cipher + off, n, inbuf,
				       64 * 1024 + 16, &produced) != 0) {
			set_error("module: decrypt failed");
			goto done;
		}

		ZSTD_inBuffer input = {inbuf, produced, 0};
		while (input.pos < input.size && !frame_done) {
			ZSTD_outBuffer output = {outbuf, 64 * 1024, 0};
			size_t ret = ZSTD_decompressStream(ds, &output, &input);
			if (ZSTD_isError(ret)) {
				set_error("module: decompress failed");
				goto done;
			}
			if (output.pos > 0) {
				if (write_all(fd, outbuf, output.pos) != 0) {
					set_error("module: write failed");
					goto done;
				}
				explicit_bzero(outbuf, output.pos);
			}
			if (ret == 0) {
				frame_done = 1;
			}
		}
		explicit_bzero(inbuf, produced);
		off += n;
	}

	{
		size_t final_len = 0;
		if (mbedtls_gcm_finish(gcm, NULL, 0, &final_len, tag,
				       sizeof(tag)) != 0) {
			set_error("module: finish failed");
			goto done;
		}
		if (mbedtls_ct_memcmp(tag, want_tag, PAYLOAD_TAG_LEN) != 0) {
			set_error("module: authentication failed");
			goto done;
		}
		explicit_bzero(tag, sizeof(tag));
	}

	if (!frame_done) {
		set_error("module: truncated stream");
		goto done;
	}
	rc = 0;

done:
	explicit_bzero(real_key, sizeof(real_key));
	if (ds != NULL) {
		ZSTD_freeDStream(ds);
	}
	if (gcm != NULL) {
		mbedtls_gcm_free(gcm);
	}
	secure_arena_free(gcm_mem);
	secure_arena_free(inbuf);
	secure_arena_free(outbuf);
	return rc;
}

/*
 * resolve_tunnel / resolve_stealth return 0 only when every entry point is
 * present. A module that exports some of its table but not all of it is treated
 * as absent: a half-bound table is worse than a missing one.
 */
static int resolve_tunnel(void *h) {
	*(void **)(&g_tunnel.probe) = dlsym(h, "rt_tun_probe");
	*(void **)(&g_tunnel.start) = dlsym(h, "rt_tun_start");
	*(void **)(&g_tunnel.stop) = dlsym(h, "rt_tun_stop");
	*(void **)(&g_tunnel.host) = dlsym(h, "rt_tun_host");
	return (g_tunnel.probe && g_tunnel.start && g_tunnel.stop &&
		g_tunnel.host)
		       ? 0
		       : -1;
}

static int resolve_stealth(void *h) {
	*(void **)(&g_stealth.probe) = dlsym(h, "rt_stl_probe");
	*(void **)(&g_stealth.boot) = dlsym(h, "rt_stl_boot");
	*(void **)(&g_stealth.get) = dlsym(h, "rt_stl_get");
	*(void **)(&g_stealth.scrub) = dlsym(h, "rt_stl_scrub");
	return (g_stealth.probe && g_stealth.boot && g_stealth.get &&
		g_stealth.scrub)
		       ? 0
		       : -1;
}

static int resolve_core(void *h) {
	*(void **)(&g_core.start) = dlsym(h, "service_start");
	*(void **)(&g_core.stop) = dlsym(h, "service_stop");
	*(void **)(&g_core.diag) = dlsym(h, "service_diag");
	return (g_core.start && g_core.stop && g_core.diag) ? 0 : -1;
}

static void *map_module(module_slot *slot, int idx) {
	const unsigned char *start = slot->blob();
	const unsigned char *end = blob0_end();
	if (idx == 1) {
		end = blob1_end();
	} else if (idx == 2) {
		end = blob2_end();
	}
	size_t len = (size_t)(end - start);
	if (len == 0) {
		return NULL;
	}

	/*
	 * Every module carries its own reserved word in the payload header, and
	 * that word alone selects the shard order and the per-build mask. There is
	 * no separate key: a module cannot be decrypted with another slot's header,
	 * which is what makes extracting one module useless for opening the rest.
	 */
	uint16_t reserved = (uint16_t)(start[6] | (start[7] << 8));
	unsigned char key[32];
	compose_key(key, g_key_shards, reserved);

	char path[64];
	int is_memfd = 0;
	int fd = create_output(slot->name, path, sizeof(path), &is_memfd);
	if (fd < 0) {
		explicit_bzero(key, sizeof(key));
		return NULL;
	}
	if (stream_module(fd, start, len, key) != 0) {
		explicit_bzero(key, sizeof(key));
		close(fd);
		if (!is_memfd) {
			unlink(path);
		}
		return NULL;
	}
	explicit_bzero(key, sizeof(key));

	(void)seal_output(fd, is_memfd);
	if (is_memfd) {
		(void)lseek(fd, 0, SEEK_SET);
	} else {
		close(fd);
	}

	void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
	int saved = errno;
	if (is_memfd) {
		close(fd);
	} else {
		unlink(path);
	}
	errno = saved;
	return h;
}

static void zero_view(void) {
	memset(&g_view, 0, sizeof(g_view));
	g_view.magic = RT_VIEW_MAGIC;
	g_view.version = RT_ABI_VERSION;
}

static void probe_and_bind(void) {
	for (int i = 0; i < 3; i++) {
		module_slot *slot = &g_modules[i];
		slot->handle = map_module(slot, i);
		if (slot->handle == NULL) {
			continue;
		}

		int rc = -1;
		switch (i) {
		case 0:
			rc = resolve_core(slot->handle);
			break;
		case 1:
			rc = resolve_tunnel(slot->handle);
			break;
		default:
			rc = resolve_stealth(slot->handle);
			break;
		}
		if (rc != 0) {
			dlclose(slot->handle);
			slot->handle = NULL;
			continue;
		}

		/*
		 * rt_probe doubles as the ABI handshake for the two plugins. A module
		 * built against a different rt_view refuses here instead of
		 * misreading fields later. The core has no probe: it is the ABI, not
		 * a consumer of it.
		 */
		uint32_t (*probe)(const rt_view *) = NULL;
		if (i == 1) {
			probe = g_tunnel.probe;
		} else if (i == 2) {
			probe = g_stealth.probe;
		}
		if (probe != NULL && probe(&g_view) != (int)slot->expected_cap) {
			dlclose(slot->handle);
			slot->handle = NULL;
			continue;
		}

		slot->present = 1;
		g_view.caps |= slot->cap_bit;
	}
}

static void load_once(void) {
	harden_process();
	secure_arena_init();
	zero_view();
	probe_and_bind();

	if (!g_modules[0].present) {
		set_error(g_error[0] != '\0' ? g_error : "core module unavailable");
		return;
	}

	/* Bind the plugins into the core before anything else uses them. The core
	 * keeps whatever it was given for the life of the process. */
	bind_core_modules();

	/* Stealth runs before the core reads any configuration: it snapshots the
	 * real environment, then the core's own reads go through rt_stl_get. */
	if (g_modules[2].present && g_stealth.boot) {
		(void)g_stealth.boot(&g_view, NULL);
	}
}

static int ensure_ready(void) {
	if (pthread_once(&g_once, load_once) != 0) {
		set_error("pthread_once failed");
		return -1;
	}
	return g_modules[0].present ? 0 : -1;
}

char *service_start(const char *config) {
	if (ensure_ready() != 0) {
		return strdup(g_error[0] != '\0' ? g_error : "core load failed");
	}
	char *ret = g_core.start(config);
	/* The scrub happens after the core has copied what it needs: the launcher
	 * and the tunnel child must not inherit live tokens. */
	if (g_modules[2].present && g_stealth.scrub) {
		(void)g_stealth.scrub(&g_view);
	}
	return ret;
}

int service_stop(void) {
	if (g_modules[1].present && g_tunnel.stop) {
		(void)g_tunnel.stop(&g_view);
	}
	if (!g_modules[0].present) {
		return 0;
	}
	return g_core.stop();
}

char *service_diag(void) {
	if (ensure_ready() != 0) {
		return NULL;
	}
	return g_core.diag();
}

/* Exposed so the launcher (or an operator with gdb) can see which modules
 * bound without enabling DEBUG_LOG on the service itself. */
int rt_caps(void) {
	if (ensure_ready() != 0) {
		return 0;
	}
	return (int)g_view.caps;
}

/*
 * Hand the resolved plugin tables to the core.
 *
 * The core is a Go runtime; it knows nothing about dlopen, and it must not. It
 * exports rt_bind_modules(rt_tunnel_api *, rt_stealth_api *) and this is the
 * only place that calls it, once, with whatever was actually present. A nil
 * argument means "this module is absent, use the in-tree fallback" -- which is
 * why the call is made even when both are nil.
 */
static void bind_core_modules(void) {
	typedef void (*bind_fn)(rt_tunnel_api *, rt_stealth_api *);
	bind_fn bind = NULL;
	if (g_modules[0].present) {
		*(void **)(&bind) = dlsym(g_modules[0].handle, "rt_bind_modules");
	}
	if (bind != NULL) {
		bind(g_modules[1].present ? &g_tunnel : NULL,
		     g_modules[2].present ? &g_stealth : NULL);
	}
}

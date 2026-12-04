/*
 * Cross-module ABI shared by the three libraries.
 *
 * The loader maps librt-core.so, librt-tun.so and librt-stl.so, resolves the
 * function table in each, and hands the same rt_view to all of them. Keeping
 * the struct layout fixed here is what lets a module be rebuilt on its own
 * without relinking the others: bump ABI_VERSION whenever a field changes
 * meaning, and every module refuses a view whose version it does not know.
 *
 * Rules for this header:
 *   - fixed-width types only, no size_t, no pointers to Go memory
 *   - fields are append-only; never reorder, never reuse a slot
 *   - everything is passed by pointer and is read-only to the callee
 */

#ifndef RT_ABI_H
#define RT_ABI_H

#include <stdint.h>

#define RT_ABI_VERSION 1u
#define RT_VIEW_MAGIC 0x52545657u /* "RTVW" */

/* Module presence bits reported back by each module's rt_probe(). */
#define RT_CAP_CORE 0x01u
#define RT_CAP_TUNNEL 0x02u
#define RT_CAP_STEALTH 0x04u

/* Result codes. Zero is always success; a module never returns a positive
 * value that could be mistaken for a length. */
#define RT_OK 0
#define RT_ERR_ABI (-1)  /* rt_view magic or version mismatch */
#define RT_ERR_ARG (-2)  /* null or malformed argument */
#define RT_ERR_STATE (-3) /* called in the wrong lifecycle state */
#define RT_ERR_SYS (-4)  /* syscall / allocation failure */

/*
 * Read-only snapshot of the runtime state, rebuilt by the core immediately
 * before it calls into another module. Strings are NUL-terminated, UTF-8, and
 * owned by the caller's stack: a callee must copy anything it keeps.
 */
typedef struct {
	uint32_t magic;   /* RT_VIEW_MAGIC */
	uint32_t version; /* RT_ABI_VERSION */
	uint32_t caps;    /* RT_CAP_* bits the caller believes are present */

	int32_t port;       /* main listener */
	int32_t realityPort;/* VLESS-REALITY */
	int32_t hy2Port;    /* Hysteria2 UDP */
	int32_t argoPort;   /* local origin the tunnel proxies to */
	int32_t httpPort;   /* frontend / subscription */
	int32_t subFileTTL; /* seconds, 0 = node file disabled */

	uint8_t tunnelUp;    /* 1 once the tunnel reported a hostname */
	uint8_t disableArgo; /* 1 when the build or env turned argo off */
	uint8_t udpOK;       /* 1 when outbound UDP probe succeeded */
	uint8_t _pad0;

	/* Strings below are pointers into caller-owned storage. */
	const char *uuid;
	const char *baseDir;
	const char *runtimeDir;
	const char *subPath;
	const char *realitySNI;
	const char *hy2SNI;
	const char *argoDomain;
	const char *argoProto; /* "http2" | "quic" | "auto" */
	const char *tunnelMode;/* "quick" | "fixed" | "" */
	const char *tunnelHost;
	const char *nodeTag;
	const char *asTag;
	const char *cfIP;
	const char *serverIP;
	const char *certPin;
} rt_view;

/* ------------------------------------------------------------------------
 * tunneld: the embedded cloudflared client
 *
 *   rt_probe  -> RT_CAP_TUNNEL
 *   rt_start  -> 0 once the client is running, RT_ERR_* otherwise
 *   rt_stop   -> 0 when the client is down
 *   rt_host   -> copies the discovered hostname into buf, returns its length
 *                or 0 while the tunnel has not come up yet
 * --------------------------------------------------------------------- */
typedef int (*rt_probe_fn)(const rt_view *);
typedef int (*rt_tunnel_start_fn)(const rt_view *);
typedef int (*rt_tunnel_stop_fn)(const rt_view *);
typedef int (*rt_tunnel_host_fn)(const rt_view *, char *buf, int cap);

typedef struct {
	rt_probe_fn probe;
	rt_tunnel_start_fn start;
	rt_tunnel_stop_fn stop;
	rt_tunnel_host_fn host;
} rt_tunnel_api;

/* ------------------------------------------------------------------------
 * stealthd: argv/environ scrubbing and process hardening
 *
 *   rt_probe -> RT_CAP_STEALTH
 *   rt_boot  -> snapshot the real environment before anything zeroes it;
 *               returns the number of entries copied, or RT_ERR_*
 *   rt_get   -> copy one snapshotted value into buf, returns its length, or
 *               0 when the key was never present
 *   rt_scrub -> zero sensitive values out of the live environ block
 * --------------------------------------------------------------------- */
typedef int (*rt_boot_fn)(const rt_view *, char *const envp[]);
typedef int (*rt_get_fn)(const char *key, char *buf, int cap);
typedef int (*rt_scrub_fn)(const rt_view *);

typedef struct {
	rt_probe_fn probe;
	rt_boot_fn boot;
	rt_get_fn get;
	rt_scrub_fn scrub;
} rt_stealth_api;

/* ------------------------------------------------------------------------
 * core: the service entry points the launcher binds to
 * --------------------------------------------------------------------- */
typedef char *(*rt_start_fn)(const char *config);
typedef int (*rt_stop_fn)(void);
typedef char *(*rt_diag_fn)(void);

typedef struct {
	rt_start_fn start;
	rt_stop_fn stop;
	rt_diag_fn diag;
} rt_core_api;

#endif /* RT_ABI_H */

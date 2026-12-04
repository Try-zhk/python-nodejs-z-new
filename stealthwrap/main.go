/*
 * stealthd -- process hardening and environment scrubbing, built as a
 * standalone c-shared library (librt-stl.so).
 *
 * This module used to live inside the core as stealth_linux.go, where it wrote
 * straight into app.envOverrides. Splitting it out means it may only touch
 * process-wide state that is genuinely global: the environ block, rlimits,
 * PR_SET_DUMPABLE and PR_SET_NAME. Anything that belongs to the service (ports,
 * paths, the runtime state) arrives through rt_view and is read-only here.
 *
 * The exported surface is rt_stl_probe / rt_stl_boot / rt_stl_get / rt_stl_scrub,
 * declared in tools/rt_abi.h. The core resolves them with dlsym after dlopen and
 * keeps the resulting rt_stealth_api for the life of the process.
 */

package main

/*
#cgo CFLAGS: -I${SRCDIR}/../tools
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

// rt_abi.h is the contract shared with the loader and the core; it lives in
// tools/ so all three modules compile against one copy.
#include "rt_abi.h"

static int abi_ok(const rt_view *v) {
	if (v == NULL) {
		return 0;
	}
	if (v->magic != RT_VIEW_MAGIC || v->version != RT_ABI_VERSION) {
		return 0;
	}
	return 1;
}

#ifdef __linux__
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>

extern char **environ;

// wipe_prefix zero-fills the VALUE of matching NAME=... entries and keeps the
// name.
//
// Zero-filling is deliberate. The Go runtime caches pointers into this block,
// so os.Getenv() keeps returning a string whose bytes are now NUL; rt_stl_get
// resolves it from the boot snapshot instead, where the real token still lives.
// Scrambling to letters would look like a usable value and silently break
// callers that read late.
static void wipe_prefix(const char *prefix) {
	size_t plen = strlen(prefix);
	char **e;

	if (plen == 0) {
		return;
	}
	for (e = environ; e != NULL && *e != NULL; e++) {
		char *entry = *e;
		char *eq;
		if (strncmp(entry, prefix, plen) != 0) {
			continue;
		}
		eq = strchr(entry, '=');
		if (eq == NULL) {
			continue;
		}
		memset(eq + 1, 0, strlen(eq + 1));
	}
}

static void drop_core_dumps(void) {
	struct rlimit rl;
	rl.rlim_cur = 0;
	rl.rlim_max = 0;
	(void)setrlimit(RLIMIT_CORE, &rl);
	(void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
}

static void set_comm(const char *name) {
	if (name != NULL && name[0] != '\0') {
		(void)prctl(PR_SET_NAME, name, 0, 0, 0);
	}
}
#else
// Non-Linux hosts still compile the module so the CI matrix needs no special
// case; the exported entry points degrade to no-ops.
static void wipe_prefix(const char *prefix) { (void)prefix; }
static void drop_core_dumps(void) {}
static void set_comm(const char *name) { (void)name; }
#endif
*/
import "C"

import (
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"unsafe"
)

// snapshot holds the environment copied at boot. The Go runtime caches
// pointers into the real environ block, so once scrub zeroes those values a
// later os.Getenv() returns a NUL-laden string. get() is what the core uses
// instead, and it must keep working after scrub has run.
var (
	snapMu   sync.RWMutex
	snapshot map[string]string
)

// sensitivePrefixes are the variables that must not stay readable in
// /proc/<pid>/environ once their values have been copied into the service.
var sensitivePrefixes = []string{
	"ARGO_AUTH",
	"ARGO_DOMAIN",
	"TG_BOT_TOKEN",
	"SUB_TOKEN",
	"TUNNEL_TOKEN",
	"TUNNEL_PROXY",
}

func takeSnapshot() int {
	snapMu.Lock()
	defer snapMu.Unlock()
	if snapshot == nil {
		snapshot = make(map[string]string, 64)
	}
	for _, kv := range os.Environ() {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		k, v := kv[:eq], kv[eq+1:]
		// First writer wins: a duplicated key would otherwise resolve to the
		// later, already-scrubbed entry.
		if _, exists := snapshot[k]; !exists {
			snapshot[k] = v
		}
	}
	return len(snapshot)
}

// lookup returns the boot-time value for key. The second return value is false
// when the key was absent, which the C side reports as length 0.
func lookup(key string) (string, bool) {
	snapMu.RLock()
	defer snapMu.RUnlock()
	v, ok := snapshot[key]
	return v, ok
}

// copyOut writes s into buf and returns the length written, or RT_ERR_ARG when
// the caller's buffer is too small. No NUL is appended by the module; the C
// shim terminates the buffer.
func copyOut(buf *C.char, cap int, s string) C.int {
	if cap <= 0 {
		return C.int(C.RT_ERR_ARG)
	}
	if len(s) >= cap {
		return C.int(C.RT_ERR_ARG)
	}
	if len(s) > 0 {
		dst := unsafe.Slice((*byte)(unsafe.Pointer(buf)), cap)
		copy(dst, s)
		dst[len(s)] = 0
	} else if cap > 0 {
		dst := unsafe.Slice((*byte)(unsafe.Pointer(buf)), 1)
		dst[0] = 0
	}
	return C.int(len(s))
}

// ---------------------------------------------------------------------------
// exported C ABI
// ---------------------------------------------------------------------------

//export rt_stl_probe
func rt_stl_probe(v *C.rt_view) C.int {
	if C.abi_ok(v) == 0 {
		return C.int(C.RT_ERR_ABI)
	}
	return C.int(C.RT_CAP_STEALTH)
}

//export rt_stl_boot
func rt_stl_boot(v *C.rt_view, envp **C.char) C.int {
	if C.abi_ok(v) == 0 {
		return C.int(C.RT_ERR_ABI)
	}
	_ = envp // the Go side reads os.Environ(); envp is accepted for ABI parity

	n := takeSnapshot()

	// Crash reporting off first: a panic trace in a 256 MB panel container is
	// both a leak and a fingerprint.
	debug.SetTraceback("none")
	_ = os.Setenv("GOTRACEBACK", "none")

	// Core dumps and ptrace from non-root.
	C.drop_core_dumps()

	// The argv rewrite is opt-in and writes into our own stack range, so it
	// stays behind KSRT_HARDEN=1. It is also inert after PR_SET_DUMPABLE=0 for
	// an unprivileged process, which is why it is not on by default.
	if strings.TrimSpace(envLookup("KSRT_HARDEN")) == "1" {
		scrubArgv()
	}
	if name := strings.TrimSpace(envLookup("KS_PROC_NAME")); name != "" {
		cs := C.CString(name)
		C.set_comm(cs)
		C.free(unsafe.Pointer(cs))
	}

	if n > 0 {
		return C.int(n)
	}
	return C.int(C.RT_OK)
}

//export rt_stl_get
func rt_stl_get(key *C.char, buf *C.char, cap C.int) C.int {
	if key == nil || buf == nil {
		return C.int(C.RT_ERR_ARG)
	}
	k := C.GoString(key)
	v, ok := lookup(k)
	if !ok {
		if cap > 0 {
			dst := unsafe.Slice((*byte)(unsafe.Pointer(buf)), 1)
			dst[0] = 0
		}
		return 0
	}
	return copyOut(buf, int(cap), v)
}

//export rt_stl_scrub
func rt_stl_scrub(v *C.rt_view) C.int {
	if C.abi_ok(v) == 0 {
		return C.int(C.RT_ERR_ABI)
	}
	if strings.TrimSpace(envLookup("KSRT_STEALTH")) == "0" {
		return C.int(C.RT_OK)
	}
	for _, p := range sensitivePrefixes {
		cp := C.CString(p)
		C.wipe_prefix(cp)
		C.free(unsafe.Pointer(cp))
	}
	return C.int(C.RT_OK)
}

// envLookup reads through the snapshot first so control knobs keep their value
// even after a previous scrub zeroed the live entry.
func envLookup(key string) string {
	if v, ok := lookup(key); ok {
		return v
	}
	return os.Getenv(key)
}

func main() {}

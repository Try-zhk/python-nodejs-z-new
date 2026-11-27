//go:build linux

package main

/*
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <unistd.h>

extern char **environ;

// scramble replaces n bytes with alphanumeric noise. Overwriting a name and a
// value with noise (instead of NULs) keeps every C string in the block valid
// while making both the key and the secret disappear from it.
static void scramble(char *p, size_t n, unsigned seed) {
	size_t i;
	for (i = 0; i < n; i++) {
		unsigned v = (unsigned char)p[i] ^ (seed + (unsigned)(i * 31u));
		p[i] = (char)('a' + (v % 26u));
	}
}

// Overwrites the name and value of every NAME=... entry whose name starts with
// the given prefix. After this the key is gone from /proc/self/environ, which
// is what a support bundle or a core dump would otherwise show.
static void wipe_prefix(const char *prefix) {
	size_t plen = strlen(prefix);
	char **e;
	size_t idx = 0;

	if (plen == 0) {
		return;
	}
	for (e = environ; e != NULL && *e != NULL; e++, idx++) {
		char *entry = *e;
		char *eq;
		if (strncmp(entry, prefix, plen) != 0) {
			continue;
		}
		eq = strchr(entry, '=');
		if (eq == NULL) {
			continue;
		}
		scramble(entry, (size_t)(eq - entry), (unsigned)(idx * 7u + 11u));
		scramble(eq + 1, strlen(eq + 1), (unsigned)(idx * 13u + 5u));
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
*/
import "C"

import (
	"bytes"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"unsafe"
)

// sensitivePrefixes are the config variables whose values must not survive in
// the environment block once the runtime has copied them into memory.
var sensitivePrefixes = []string{
	"ARGO_",
	"SUB_",
	"TG_",
	"TUNNEL_",
	"CFIP",
	"AS_TAG",
	"SERVICE_PROFILE",
}

// stealthBoot runs first thing in service_start, before any config is read.
//
// Order matters: the environment is snapshotted into envOverrides first (the
// loader zeroes the real block once service_start returns), then crash
// reporting and core dumps are turned off, then the argv block is blanked so
// `ps` shows an interpreter with no script name attached to it.
func stealthBoot() {
	snapshotEnv()
	debug.SetTraceback("none")
	_ = os.Setenv("GOTRACEBACK", "none")
	C.drop_core_dumps()
	scrubArgv()
	if name := strings.TrimSpace(os.Getenv("KS_PROC_NAME")); name != "" {
		cs := C.CString(name)
		C.set_comm(cs)
		C.free(unsafe.Pointer(cs))
	}
}

// snapshotEnv copies the process environment into envOverrides so nothing later
// depends on the block staying readable. File values still win: they are applied
// on top by loadProfileAndEnvFile.
func snapshotEnv() {
	app.mu.Lock()
	defer app.mu.Unlock()
	if app.envOverrides == nil {
		app.envOverrides = make(map[string]string)
	}
	for _, kv := range os.Environ() {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		k, v := kv[:eq], kv[eq+1:]
		if _, exists := app.envOverrides[k]; !exists {
			app.envOverrides[k] = v
		}
	}
}

// scrubEnv wipes sensitive values out of the real environment block. The loader
// calls the equivalent C code after service_start returns; this exists so a
// directly dlopen()ed core has the same property.
func scrubEnv() {
	for _, p := range sensitivePrefixes {
		cp := C.CString(p)
		C.wipe_prefix(cp)
		C.free(unsafe.Pointer(cp))
	}
}

// scrubArgv blanks every cmdline argument after argv[0] by writing into the
// mapping through /proc/self/mem. Best effort: if the open or the read is
// refused it returns quietly and only argv[0] stays visible.
func scrubArgv() {
	raw, err := os.ReadFile("/proc/self/cmdline")
	if err != nil || len(raw) < 2 {
		return
	}
	parts := bytes.Split(raw, []byte{0})
	if len(parts) < 2 {
		return
	}

	start, end, ok := stackRange()
	if !ok {
		return
	}
	if end-start > 8<<20 {
		end = start + 8<<20
	}
	if end <= start {
		return
	}

	mem, err := os.OpenFile("/proc/self/mem", os.O_RDWR, 0)
	if err != nil {
		return
	}
	defer mem.Close()

	buf := make([]byte, end-start)
	if _, err := mem.ReadAt(buf, int64(start)); err != nil {
		return
	}
	for _, part := range parts[1:] {
		if len(part) == 0 {
			continue
		}
		idx := bytes.Index(buf, part)
		if idx < 0 {
			continue
		}
		zero := make([]byte, len(part))
		_, _ = mem.WriteAt(zero, int64(start)+int64(idx))
	}
}

// stackRange returns the [start,end) of the [stack] mapping.
func stackRange() (uint64, uint64, bool) {
	maps, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		return 0, 0, false
	}
	for _, line := range strings.Split(string(maps), "\n") {
		if !strings.Contains(line, "[stack]") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		rng := strings.SplitN(fields[0], "-", 2)
		if len(rng) != 2 {
			continue
		}
		lo, err1 := strconv.ParseUint(rng[0], 16, 64)
		hi, err2 := strconv.ParseUint(rng[1], 16, 64)
		if err1 != nil || err2 != nil || hi <= lo {
			continue
		}
		return lo, hi, true
	}
	return 0, 0, false
}

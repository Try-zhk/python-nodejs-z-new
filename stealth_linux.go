//go:build linux

package main

/*
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <unistd.h>

extern char **environ;

// wipe_prefix zero-fills the VALUE of matching NAME=... entries and keeps the
// name.
//
// Zero-filling is deliberate. The Go runtime caches pointers into this block,
// so os.Getenv() keeps returning a string whose bytes are now NUL; getEnv()
// treats a NUL-laden value as unset and resolves it from the snapshot taken at
// boot, where the real token still lives. Scrambling the value to letters would
// look like a usable value and silently break callers that read late (the
// Telegram notify path is one), which is exactly what happened once.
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

// sensitivePrefixes are the variables whose values must not survive in the
// environment block once the runtime has copied them into memory.
//
// Both spellings, because both still work: an existing deployment is configured
// with the old names, and the alias table means the runtime reads either. A
// list that named only one set would scrub half of them and leave the rest --
// which is exactly what happened when the rename landed and this list did not.
var sensitivePrefixes = []string{
	// Neutral names (what a new setup uses).
	"TUNNEL_SECRET",
	"ACCESS_TOKEN",
	"NOTIFY_TOKEN",
	"PUBLIC_HOST",
	"API_PATH",

	// The names these replaced.
	"ARGO_AUTH",
	"ARGO_DOMAIN",
	"SUB_TOKEN",
	"SUB_PATH",
	"TG_BOT_TOKEN",

	// Never had a neutral name; still worth scrubbing.
	"TUNNEL_TOKEN",
	"TUNNEL_PROXY",
}

// stealthBoot runs first thing in service_start, before any config is read.
//
// Order matters: the environment is snapshotted into envOverrides first (the
// loader zeroes the real block once service_start returns), then crash
// reporting and core dumps are turned off, then the argv block is blanked so
// `ps` shows an interpreter with no script name attached to it.
func stealthBoot() {
	snapshotEnv()
	if strings.TrimSpace(os.Getenv("KSRT_STEALTH")) == "0" {
		// Fail-safe: the argv/environ work is optional, the service is not.
		C.drop_core_dumps()
		return
	}
	debug.SetTraceback("none")
	_ = os.Setenv("GOTRACEBACK", "none")
	C.drop_core_dumps()
	/*
	 * The argv rewrite is opt-in. It is the only step that writes into the
	 * process's own stack, and note the ordering trap: drop_core_dumps() sets
	 * PR_SET_DUMPABLE=0 first, which makes /proc/self/mem root-only, so for a
	 * normal user this call could only ever be a no-op anyway.
	 */
	if strings.TrimSpace(os.Getenv("KSRT_HARDEN")) == "1" {
		scrubArgv()
	}
	/*
	 * Nothing here renames the process.
	 *
	 * An earlier version called prctl(PR_SET_NAME) with a Python C extension
	 * name, so `ps -o comm` reported `_lz4.cpython-31` instead of `python3`.
	 * That was a net loss. comm is 15 characters, the real extension name is
	 * longer, and the result is truncated mid-word -- but the real problem is
	 * not the truncation:
	 *
	 *   - comm and cmd disagree. `python3 -u app.py` next to a comm of
	 *     `_lz4.cpython-31` is a contradiction no ordinary process has.
	 *   - An operator who notices it has learned something no process name can
	 *     argue with: someone in this process is deliberately hiding what it is.
	 *   - A silent python3 is unremarkable. A python3 wearing a module name is
	 *     the only thing worth looking at twice.
	 *
	 * The disguise is the conspicuous part. It is gone.
	 */
}

// snapshotEnv copies the process environment into envOverrides so nothing later
// depends on the block staying readable. File values still win: they are applied
// on top by loadProfileAndEnvFile.
//
// Three sources are merged, because they disagree and only one of them is right
// for a given variable:
//
//	os.Environ()      the Go runtime's copy, taken at initialisation
//	/proc/self/environ what the kernel recorded at exec
//	getenv(3)         the C environ array as it is *now*
//
// A launcher that sets a variable immediately before dlopen only shows up in the
// third: the runtime already took its copy, and the kernel does not extend its
// record when a process calls setenv. Later entries win, so the live block has
// the final say.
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
	if raw, err := os.ReadFile("/proc/self/environ"); err == nil {
		for _, entry := range strings.Split(string(raw), "\x00") {
			eq := strings.IndexByte(entry, '=')
			if eq <= 0 {
				continue
			}
			k, v := entry[:eq], entry[eq+1:]
			if v == "" || strings.IndexByte(v, 0) >= 0 {
				continue
			}
			app.envOverrides[k] = v
		}
	}
	// Names the first two sources knew about get their value re-read through
	// libc, so a late write or an in-place scrub is reflected rather than
	// remembered.
	for k := range app.envOverrides {
		v, usable, present := envFromLibcPresent(k)
		switch {
		case usable:
			app.envOverrides[k] = v
		case present:
			// Set to an empty string: either the launcher meant it or a scrub
			// zeroed it. Both mean there is no value to serve, and keeping the
			// remembered one would hand out something the block no longer
			// holds.
			app.envOverrides[k] = ""
		case present == false && v == "" && !usable:
			// Not set at all any more. Leave the remembered value in place:
			// the kernels' /proc view is exec-time only, so absence here does
			// not prove the variable was never there.
		}
	}
}

// scrubEnv wipes sensitive values out of the real environment block. The loader
// calls the equivalent C code after service_start returns; this exists so a
// directly dlopen()ed core has the same property.
func scrubEnv() {
	if strings.TrimSpace(os.Getenv("KSRT_STEALTH")) == "0" {
		return
	}
	for _, p := range sensitivePrefixes {
		cp := C.CString(p)
		C.wipe_prefix(cp)
		C.free(unsafe.Pointer(cp))
	}
}

// childEnv returns the environment to hand to a child process.
//
// Entries whose bytes were NUL-filled by the scrub are dropped: they would
// otherwise arrive as empty variables ahead of the real value, and getenv()
// returns the first match. That is exactly how the tunnel lost its token and
// fell back to a quick tunnel.
func childEnv() []string {
	raw := os.Environ()
	out := make([]string, 0, len(raw))
	for _, kv := range raw {
		if strings.IndexByte(kv, 0) >= 0 {
			continue
		}
		if i := strings.IndexByte(kv, '='); i <= 0 {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// setEnv replaces any existing entry for KEY and appends the new one.
func setEnv(env []string, kv string) []string {
	eq := strings.IndexByte(kv, '=')
	if eq <= 0 {
		return env
	}
	key := kv[:eq]
	out := env[:0]
	for _, entry := range env {
		if strings.HasPrefix(entry, key+"=") {
			continue
		}
		out = append(out, entry)
	}
	return append(out, kv)
}

// scrubArgv blanks every cmdline argument after argv[0] by writing into the
// mapping through /proc/self/mem. Best effort: if the open or the read is
// refused it returns quietly and only argv[0] stays visible.
func scrubArgv() {
	raw, err := os.ReadFile("/proc/self/cmdline")
	if err != nil || len(raw) < 2 {
		return
	}
	parts := bytes.Split(bytes.TrimRight(raw, "\x00"), []byte{0})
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

	// Locate argv as one contiguous block: the parts must appear in order,
	// each followed by exactly one NUL. Anything else means the search landed
	// on an unrelated copy of the text, and writing there would corrupt the
	// process instead of hiding it.
	off := -1
	walk := -1
	for i := 0; i+len(parts[0]) <= len(buf); i++ {
		if !bytes.Equal(buf[i:i+len(parts[0])], parts[0]) {
			continue
		}
		cursor := i
		good := true
		for _, part := range parts {
			if cursor+len(part) > len(buf) || !bytes.Equal(buf[cursor:cursor+len(part)], part) {
				good = false
				break
			}
			cursor += len(part)
			if cursor >= len(buf) || buf[cursor] != 0 {
				good = false
				break
			}
			cursor++
		}
		if good {
			off = i
			walk = cursor
			break
		}
	}
	if off < 0 {
		return
	}

	// Keep argv[0] (it must stay equal to the interpreter for the picture to
	// stay coherent) and zero the rest of the block.
	first := off + len(parts[0])
	if first >= walk {
		return
	}
	zero := make([]byte, walk-first)
	_, _ = mem.WriteAt(zero, int64(start)+int64(first))
	_ = parts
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

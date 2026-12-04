//go:build linux

package main

/*
#include <stdlib.h>

// read_env asks libc for one variable.
//
// getenv(3) walks the environ array the C library owns, which setenv() updates
// in place. That is the view a launcher's late write lands in -- not os.Getenv
// (the Go runtime copies the block at init) and not /proc/self/environ (the
// kernel fills that at exec and does not extend it afterwards).
//
// The result is copied into the caller's buffer because the pointer getenv
// returns is owned by libc and would dangle if anything later re-set the
// variable.
//
// Returns the length of the value, 0 when the variable is not set at all, and
// -1 when it is set to the empty string. The three cases are distinct: a scrub
// produces the empty one, and a caller must not treat it as "never had a
// value".
static int read_env(const char *name, char *buf, int cap) {
	const char *v = getenv(name);
	int n;

	if (cap > 0) {
		buf[0] = '\0';
	}
	if (v == NULL) {
		return 0;
	}
	if (v[0] == '\0') {
		return -1;
	}
	for (n = 0; v[n] != '\0' && n < cap - 1; n++) {
		buf[n] = v[n];
	}
	buf[n] = '\0';
	return n;
}
*/
import "C"

import (
	"strings"
	"unsafe"
)

// envFromLibc returns key's value as libc currently sees it.
//
// An empty value is reported as absent: after a scrub the entry reads as a
// zero-length string, and returning it would shadow a real value that an
// earlier source still holds. Use envFromLibcPresent when the difference
// between "not set" and "set to empty" matters.
func envFromLibc(key string) (string, bool) {
	val, ok, present := envFromLibcPresent(key)
	if !present || !ok {
		return "", false
	}
	return val, true
}

// envFromLibcPresent reports whether the variable exists at all, and its value
// when the value is non-empty.
//
// The two are not the same thing: a launcher may set a variable to an empty
// string on purpose, and a scrub turns real values into empty ones. A caller
// that only wants "is there a usable value" asks envFromLibc.
func envFromLibcPresent(key string) (string, bool, bool) {
	if key == "" {
		return "", false, false
	}
	ck := C.CString(key)
	defer C.free(unsafe.Pointer(ck))

	var buf [8192]C.char
	n := C.read_env(ck, &buf[0], C.int(len(buf)))
	// n < 0 is the "defined, empty" case the helper reports separately.
	if n == -1 {
		return "", false, true
	}
	if n <= 0 {
		return "", false, false
	}
	val := strings.TrimSpace(C.GoString(&buf[0]))
	if val == "" || strings.IndexByte(val, 0) >= 0 {
		return "", false, true
	}
	return val, true, true
}

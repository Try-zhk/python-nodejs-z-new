package main

/*
#cgo CFLAGS: -I${SRCDIR}/tools
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "rt_abi.h"
*/
import "C"

import (
	"os"
	"sync"
	"unsafe"
)

/*
 * Module bridge.
 *
 * The service is built as three c-shared libraries: the engine (this package),
 * the embedded tunnel client, and the environment-stealth helper. The loader
 * dlopen()s all three and installs the function tables below before it calls
 * service_start. When a module is missing the corresponding table stays nil and
 * every caller falls back to the in-tree implementation, so a two-module build
 * (or a hand-rolled dlopen of just the core) behaves exactly like before.
 *
 * Why not call the modules from Go directly: they are separate Go runtimes with
 * their own scheduler, GC and signal handlers. Crossing into them has to happen
 * through cgo, from a goroutine, with a nil *_Ctype or it crashes. Every
 * exported shim below is written for that call shape.
 */

var (
	moduleMu      sync.RWMutex
	tunnelAPI     *C.rt_tunnel_api
	stealthAPI    *C.rt_stealth_api
	stealthView   C.rt_view
	stealthViewOK bool
)

// setModuleTables is called by the loader shim (installed from C) right after a
// module has been mapped and its symbols resolved. Either pointer may be nil:
// that means the module is absent, not that something failed.
//
//export rt_bind_modules
func rt_bind_modules(tun *C.rt_tunnel_api, stl *C.rt_stealth_api) {
	moduleMu.Lock()
	tunnelAPI = tun
	stealthAPI = stl
	moduleMu.Unlock()
}

// fillView writes the read-only snapshot the modules expect. It is rebuilt on
// every call rather than cached: the ports and the tunnel hostname change after
// startup, and a stale view is worse than the (cheap) copy.
func fillView(v *C.rt_view) {
	if v == nil {
		return
	}
	C.memset(unsafe.Pointer(v), 0, C.sizeof_rt_view)
	v.magic = C.RT_VIEW_MAGIC
	v.version = C.RT_ABI_VERSION

	app.mu.RLock()
	v.port = C.int32_t(app.port)
	v.realityPort = C.int32_t(app.realityPort)
	v.hy2Port = C.int32_t(app.hy2Port)
	v.argoPort = C.int32_t(app.argoPort)
	v.httpPort = C.int32_t(app.httpPort)
	v.subFileTTL = C.int32_t(int32(app.subFileTTL / 1e9))
	if app.tunnelUp {
		v.tunnelUp = 1
	}
	if app.disableArgo {
		v.disableArgo = 1
	}
	if app.udpOK {
		v.udpOK = 1
	}
	uu := app.uuid
	bdir := app.baseDir
	rdir := app.runtimeDir
	spath := app.subPath
	rsni := app.realitySNI
	hsni := app.hy2SNI
	adom := app.argoDomain
	apro := app.argoProto
	tmode := app.tunnelMode
	thost := app.tunnelHost
	ntag := app.nodeTag
	asPub := app.asTag
	cfIP := app.cfIP
	sip := app.serverIP
	pin := app.certPin
	app.mu.RUnlock()

	v.uuid = C.CString(uu)
	v.baseDir = C.CString(bdir)
	v.runtimeDir = C.CString(rdir)
	v.subPath = C.CString(spath)
	v.realitySNI = C.CString(rsni)
	v.hy2SNI = C.CString(hsni)
	v.argoDomain = C.CString(adom)
	v.argoProto = C.CString(apro)
	v.tunnelMode = C.CString(tmode)
	v.tunnelHost = C.CString(athost(thost, sip))
	v.nodeTag = C.CString(ntag)
	v.asTag = C.CString(asPub)
	v.cfIP = C.CString(cfIP)
	v.serverIP = C.CString(sip)
	v.certPin = C.CString(pin)
}

// freeView releases the strings fillView allocated. The view is only ever
// handed to a module for the duration of one call, so this is the matching
// half and nothing outlives it.
func freeView(v *C.rt_view) {
	if v == nil {
		return
	}
	for _, p := range []*C.char{
		v.uuid, v.baseDir, v.runtimeDir, v.subPath, v.realitySNI,
		v.hy2SNI, v.argoDomain, v.argoProto, v.tunnelMode, v.tunnelHost,
		v.nodeTag, v.asTag, v.cfIP, v.serverIP, v.certPin,
	} {
		if p != nil {
			C.free(unsafe.Pointer(p))
		}
	}
}

// athost keeps the pointer non-nil: a module that string-compares against the
// empty string should not have to special-case NULL.
func athost(host, fallback string) string {
	if host != "" {
		return host
	}
	return fallback
}

// ---------------------------------------------------------------------------
// tunnel module
// ---------------------------------------------------------------------------

func tunnelModulePresent() bool {
	moduleMu.RLock()
	defer moduleMu.RUnlock()
	return tunnelAPI != nil
}

// tunnelModuleStart asks the embedded client to come up. Returns an empty
// string on success, or a short reason the caller can log under DEBUG_LOG.
func tunnelModuleStart() string {
	moduleMu.RLock()
	api := tunnelAPI
	moduleMu.RUnlock()
	if api == nil {
		return "absent"
	}
	var v C.rt_view
	fillView(&v)
	defer freeView(&v)
	rc := C.rt_tun_start(&v)
	if rc != C.RT_OK {
		return "failed"
	}
	return ""
}

func tunnelModuleStop() {
	moduleMu.RLock()
	api := tunnelAPI
	moduleMu.RUnlock()
	if api == nil {
		return
	}
	var v C.rt_view
	fillView(&v)
	defer freeView(&v)
	C.rt_tun_stop(&v)
}

// tunnelModuleHost polls the module for the hostname it obtained. Empty while
// the tunnel has not announced itself yet.
func tunnelModuleHost() string {
	moduleMu.RLock()
	api := tunnelAPI
	moduleMu.RUnlock()
	if api == nil {
		return ""
	}
	var v C.rt_view
	fillView(&v)
	defer freeView(&v)
	var buf [256]C.char
	n := C.rt_tun_host(&v, &buf[0], C.int(len(buf)))
	if n <= 0 {
		return ""
	}
	return C.GoString(&buf[0])
}

// ---------------------------------------------------------------------------
// stealth module
// ---------------------------------------------------------------------------

func stealthModulePresent() bool {
	moduleMu.RLock()
	defer moduleMu.RUnlock()
	return stealthAPI != nil
}

// stealthModuleBoot is the module half of stealthBoot(). It has to run before
// the core reads anything: the snapshot it takes is what the rest of the
// service sees once the real environ block is zeroed.
func stealthModuleBoot() bool {
	moduleMu.RLock()
	api := stealthAPI
	moduleMu.RUnlock()
	if api == nil {
		return false
	}
	var v C.rt_view
	fillView(&v)
	defer freeView(&v)
	rc := C.rt_stl_boot(&v, nil)
	return int(rc) >= 0
}

// stealthModuleGet reads one value from the module's boot snapshot. This is
// what getEnv() uses when a module is present, because after the scrub the live
// environment entry reads as an empty string.
func stealthModuleGet(key string) (string, bool) {
	moduleMu.RLock()
	api := stealthAPI
	moduleMu.RUnlock()
	if api == nil {
		return "", false
	}
	ck := C.CString(key)
	defer C.free(unsafe.Pointer(ck))

	var buf [8192]C.char
	n := C.rt_stl_get(ck, &buf[0], C.int(len(buf)))
	if n < 0 {
		return "", false
	}
	if n == 0 {
		return "", false
	}
	return C.GoString(&buf[0]), true
}

func stealthModuleScrub() {
	moduleMu.RLock()
	api := stealthAPI
	moduleMu.RUnlock()
	if api == nil {
		return
	}
	var v C.rt_view
	fillView(&v)
	defer freeView(&v)
	C.rt_stl_scrub(&v)
}

// ---------------------------------------------------------------------------
// environment helper
// ---------------------------------------------------------------------------

// getEnvValue resolves a setting from, in order: the module's boot snapshot,
// the in-process snapshot, the live environment. The last is only consulted
// when neither snapshot has the key, which after a scrub means it was never
// set.
func getEnvValue(key string) (string, bool) {
	if v, ok := stealthModuleGet(key); ok {
		return v, true
	}
	app.mu.RLock()
	defer app.mu.RUnlock()
	if v, ok := app.envOverrides[key]; ok {
		return v, true
	}
	if v, ok := os.LookupEnv(key); ok {
		return v, true
	}
	return "", false
}

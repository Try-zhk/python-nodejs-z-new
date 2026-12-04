package main

/*
#cgo CFLAGS: -I${SRCDIR}/../tools
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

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

// origin_url builds "http://127.0.0.1:<argoPort>" for fixed mode. The quick
// tunnel derives its own origin from --url, so both paths end up handing
// cloudflared a localhost address and never the panel's public one.
static int origin_url(const rt_view *v, char *buf, int cap) {
	int n;
	if (v == NULL || buf == NULL || cap <= 0) {
		return -1;
	}
	n = snprintf(buf, (size_t)cap, "http://127.0.0.1:%d", (int)v->argoPort);
	if (n < 0 || n >= cap) {
		return -1;
	}
	return n;
}
*/
import "C"

import (
	"bufio"
	"io"
	"log"
	"os"
	"regexp"
	"runtime/debug"
	"strings"
	"sync"
	"unsafe"

	"github.com/urfave/cli/v2"

	"github.com/cloudflare/cloudflared/cmd/cloudflared/cliutil"
	"github.com/cloudflare/cloudflared/cmd/cloudflared/tunnel"
	"github.com/cloudflare/cloudflared/metrics"
)

// init runs when the module is mapped, before anything in it gets a chance
// to write. Two things matter here:
//
//   - the standard log package captured the REAL stderr at package init,
//     before start() swaps os.Stderr to the capture pipe. Anything in this
//     module that writes through it (quic-go's buffer-size complaint, for
//     one, which prints a github.com/quic-go URL -- a loud fingerprint)
//     would reach the panel console. Pointing the logger at discard closes
//     that hole for good.
//   - the client is a guest in a metered process: half the default GC target
//     keeps the heap tight without thrashing.
func init() {
	log.SetOutput(io.Discard)
	debug.SetGCPercent(40)
}

var (
	mu      sync.Mutex
	running bool
	quit    chan struct{}

	hostMu   sync.Mutex
	hostname string
)

// hostPattern matches the quick-tunnel URL cloudflared prints at startup:
//
//	"Your quick Tunnel has been created! Visit it at https://x.trycloudflare.com"
var hostPattern = regexp.MustCompile(`https://[A-Za-z0-9-]+\.trycloudflare\.com`)

// start runs the tunnel client inside the calling process. The quick-tunnel
// hostname is captured from the client's own output, so the host process can
// poll cf_host() instead of parsing logs itself.
func start(localURL string) int {
	mu.Lock()
	defer mu.Unlock()
	if running {
		return 1
	}
	_ = os.Setenv("QUIC_GO_DISABLE_ECN", "1")
	metrics.RegisterBuildInfo("embedded", "unknown", "embedded")

	info := cliutil.GetBuildInfo("embedded", "embedded")
	quit = make(chan struct{})

	// Capture the client's output before its logger picks a writer: the
	// hostname is in there, and the host process should not have to scrape a
	// console to get it.
	pipeR, pipeW, err := os.Pipe()
	if err == nil {
		os.Stdout = pipeW
		os.Stderr = pipeW
		go drain(pipeR)
	}

	app := &cli.App{Name: "cf", HideHelp: true}
	app.Commands = tunnel.Commands()
	tunnel.Init(info, quit)

	args := []string{"cf", "tunnel", "--no-autoupdate",
		"--protocol", "http2", "--url", localURL}
	go func() { _ = app.Run(args) }()

	running = true
	return 0
}

// drain reads the captured output forever, recording the quick-tunnel host
// and discarding everything else. It has to keep reading: a full pipe would
// stall the client. The client's own logs never reach the panel console.
func drain(pipeR *os.File) {
	scanner := bufio.NewScanner(pipeR)
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for scanner.Scan() {
		line := scanner.Text()
		if match := hostPattern.FindString(line); match != "" {
			hostMu.Lock()
			if hostname == "" {
				hostname = strings.TrimPrefix(match, "https://")
			}
			hostMu.Unlock()
		}
	}
}

//export cf_start
func cf_start(cURL *C.char) C.int {
	if cURL == nil {
		return 2
	}
	return C.int(start(C.GoString(cURL)))
}

//export cf_stop
func cf_stop() C.int {
	mu.Lock()
	defer mu.Unlock()
	if !running || quit == nil {
		return 1
	}
	close(quit)
	quit = nil
	running = false
	return 0
}

//export cf_host
func cf_host() *C.char {
	hostMu.Lock()
	h := hostname
	hostMu.Unlock()
	if h == "" {
		return nil
	}
	return C.CString(h)
}

// ---------------------------------------------------------------------------
// rt_abi.h surface -- what the loader resolves with dlsym.
//
// The cf_* exports above stay so a hand-rolled launcher that already binds them
// keeps working; the rt_* block is the contract the three-module loader uses.
// ---------------------------------------------------------------------------

//export rt_tun_probe
func rt_tun_probe(v *C.rt_view) C.int {
	if C.abi_ok(v) == 0 {
		return C.int(C.RT_ERR_ABI)
	}
	return C.int(C.RT_CAP_TUNNEL)
}

//export rt_tun_start
func rt_tun_start(v *C.rt_view) C.int {
	if C.abi_ok(v) == 0 {
		return C.int(C.RT_ERR_ABI)
	}
	// The origin always points at the loopback port the core listens on; the
	// public hostname is never handed to the client.
	var buf [64]C.char
	const cap = C.int(64)
	if C.origin_url(v, &buf[0], cap) < 0 {
		return C.int(C.RT_ERR_ARG)
	}
	rc := start(C.GoString(&buf[0]))
	if rc != 0 {
		return C.int(C.RT_ERR_STATE)
	}
	return C.int(C.RT_OK)
}

//export rt_tun_stop
func rt_tun_stop(v *C.rt_view) C.int {
	if C.abi_ok(v) == 0 {
		return C.int(C.RT_ERR_ABI)
	}
	if cf_stop() != 0 {
		return C.int(C.RT_ERR_STATE)
	}
	return C.int(C.RT_OK)
}

//export rt_tun_host
func rt_tun_host(v *C.rt_view, buf *C.char, cap C.int) C.int {
	if C.abi_ok(v) == 0 {
		return C.int(C.RT_ERR_ABI)
	}
	if buf == nil || cap <= 0 {
		return C.int(C.RT_ERR_ARG)
	}
	hostMu.Lock()
	h := hostname
	hostMu.Unlock()
	if h == "" {
		dst := unsafe.Slice((*byte)(unsafe.Pointer(buf)), 1)
		dst[0] = 0
		return 0
	}
	if len(h) >= int(cap) {
		return C.int(C.RT_ERR_ARG)
	}
	dst := unsafe.Slice((*byte)(unsafe.Pointer(buf)), int(cap))
	copy(dst, h)
	dst[len(h)] = 0
	return C.int(len(h))
}

func main() {
	_ = unsafe.Pointer(nil)
}

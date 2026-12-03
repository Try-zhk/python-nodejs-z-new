// Package main builds the tunnel helper as a c-shared library.
//
// It lives in its own Go module on purpose: the core is built from a different
// module with a much larger dependency tree (sing-box), and the two clash over
// urfave/cli-altsrc and quic-go versions when they share one go.mod. Separate
// modules, separate .so files, no version war.
//
// Exported symbols:
//
//	cf_start(char* localURL) int   // 0 = started
//	cf_stop() int                  // 0 = stopped
package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"os"
	"sync"
	"unsafe"

	"github.com/urfave/cli/v2"

	"github.com/cloudflare/cloudflared/cmd/cloudflared/cliutil"
	"github.com/cloudflare/cloudflared/cmd/cloudflared/tunnel"
	"github.com/cloudflare/cloudflared/metrics"
)

var (
	mu      sync.Mutex
	running bool
	quit    chan struct{}
)

// cfstart runs the tunnel client inside the calling process.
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

	app := &cli.App{Name: "cf", HideHelp: true}
	app.Commands = tunnel.Commands()
	tunnel.Init(info, quit)

	args := []string{"cf", "tunnel", "--no-autoupdate", "--url", localURL}
	go func() { _ = app.Run(args) }()

	running = true
	return 0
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

func main() {
	_ = unsafe.Pointer(nil)
}

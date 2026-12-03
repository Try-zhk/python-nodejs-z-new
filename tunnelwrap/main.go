package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"bufio"
	"os"
	"regexp"
	"strings"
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

	args := []string{"cf", "tunnel", "--no-autoupdate", "--url", localURL}
	go func() { _ = app.Run(args) }()

	running = true
	return 0
}

// drain reads the captured output forever, recording the quick-tunnel host.
// It has to keep reading: a full pipe would stall the client.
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

func main() {
	_ = unsafe.Pointer(nil)
}

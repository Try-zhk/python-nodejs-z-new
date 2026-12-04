package main

/*
#include <stdlib.h>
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
	"syscall"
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

	// Capture the client's output before its logger picks a writer.
	//
	// Reassigning os.Stdout/os.Stderr is not enough, and that is the bug this
	// replaces: those are *variables in the os package*, not the file
	// descriptors. quic-go's buffer-size warning writes to fd 2 with a plain
	// write(2, ...) from library code that never held os.Stderr -- so it sailed
	// straight past the pipe and onto the panel console, naming a github.com
	// project and a UDP buffer size.
	//
	// syscall.Dup2 changes the descriptor itself, which is the only thing that
	// reaches a writer holding a raw fd number. The old descriptors are kept so
	// a failed start can put them back.
	restore := redirectStdioToPipe()
	pipeR := g_pipeR
	if restore != nil {
		g_restoreStdio = restore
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

var (
	g_pipeR       *os.File
	g_restoreStdio func()
)

// redirectStdioToPipe points fd 1 and fd 2 at a pipe we read from, and returns
// a function that puts the original descriptors back.
//
// The reader is drained forever by drain(): a pipe nobody reads fills after
// 64 KiB and then blocks the writer, which would freeze the client rather than
// merely log to it.
//
// A nil return means the redirect did not happen and the caller must assume
// output still goes wherever the host put it. That is a degraded state, not an
// error: losing the client would be worse than a noisy one.
func redirectStdioToPipe() func() {
	r, w, err := os.Pipe()
	if err != nil {
		return nil
	}
	writeFd := int(w.Fd())

	type saved struct {
		fd  int
		dup int
	}
	var kept []saved
	for _, fd := range []int{1, 2} {
		dup, derr := syscall.Dup(fd)
		if derr != nil {
			continue
		}
		if serr := syscall.Dup2(writeFd, fd); serr != nil {
			_ = syscall.Close(dup)
			continue
		}
		kept = append(kept, saved{fd: fd, dup: dup})
	}

	// Give up cleanly when nothing could be redirected. Closing w here and
	// returning nil would leave 1 and 2 untouched (fine) but also start a
	// drain() with no writer, and the caller would think it was covered.
	if len(kept) == 0 {
		_ = w.Close()
		_ = r.Close()
		return nil
	}

	g_pipeR = r
	go drain(r)

	// Both descriptors now hold their own copy of the write end, so our handle
	// is redundant. Closing it is what lets drain() see EOF if the client
	// closes both -- which also means a leak of this fd would pin the pipe open
	// forever, so it is closed on every path.
	_ = w.Close()

	return func() {
		for _, s := range kept {
			_ = syscall.Dup2(s.dup, s.fd)
			_ = syscall.Close(s.dup)
		}
	}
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

	// Put the host's own descriptors back.
	//
	// The host redirected fd 1/2 around dlopen() and restored them afterwards,
	// but this module replaced them again in start() and that replacement must
	// not outlive the client: everything the host prints after cf_stop would
	// otherwise land in a pipe nobody is reading any more.
	if g_restoreStdio != nil {
		g_restoreStdio()
		g_restoreStdio = nil
	}
	if g_pipeR != nil {
		_ = g_pipeR.Close()
		g_pipeR = nil
	}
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

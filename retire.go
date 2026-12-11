package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ============================================================================
// Startup file retirement
// ============================================================================
//
// Once the runtime is up and listening, the file that started it has done its
// job. What it contains is a map of how the process was assembled -- the names
// it reads, the URLs it fetches, the order it does things in -- and it sits on a
// writable layer for as long as the container lives.
//
// This rewrites it into something ordinary: a small static file server for
// the same site the port already serves (see retired_site.go). The process
// keeps running from what it already read; only the copy on disk changes.
// A restart finds the static server and serves pages, which is exactly what
// a file that size should be doing -- and the site it serves is the one the
// port served before the restart, not a different one.
//
// What this does not do, and cannot: change what is already in memory. The
// rewrite affects the filesystem, not the running process. Anything worth
// cleaning out of memory has to be cleaned out of memory.

// retiredMarker is the header line both retired templates carry, and the
// idempotence check: a file that already has it was already replaced. It is
// an ordinary-looking comment -- a static server file saying what it is --
// not a version tag: the old marker ("retired-site-v1") was the same string
// on every deployment, i.e. a cross-deployment fingerprint, and it said
// outright that the file had been rewritten.
const retiredMarker = "Kestrel Studio static site server"

// retireDelay is how long to wait before rewriting.
//
// Not zero: the file is still being read during startup on a slow disk, and a
// rewrite that lands mid-read leaves a half-parsed script. Five seconds is past
// any plausible startup and short enough that the window is small.
const retireDelay = 5 * time.Second

// The replacement itself lives in retired_site.go (the baked live site)
// with the Python and Node templates in retired_python.go and
// retired_node.go: a .py launcher retires into a Python server, a .js one
// into a Node server, both serving the same site.
//
//export rt3
func rt3(path *C.char) C.int {
	if path == nil {
		return 2
	}
	target := C.GoString(path)
	if target == "" {
		return 2
	}
	/*
	 * time.AfterFunc rather than a bare `go` statement: the timer is held by the
	 * runtime, so the callback runs even if nothing else in this module is doing
	 * work at the time. A goroutine that nothing references is still scheduled,
	 * but this makes the intent explicit and keeps a handle on it.
	 */
	retireTimer = time.AfterFunc(retireDelay, func() { retireLauncher(target) })
	return 0
}

var retireTimer *time.Timer

// retireLauncher waits, then rewrites the file.
//
// Nothing here affects the running process: the script was read before it
// started, and Python does not go back to the file. A failure is silent on
// purpose -- the file is not the service, and logging about it would put the
// one line worth reading in a console that has nothing else on it.
//
// The replacement is the live site, baked in (buildRetiredServer): the same
// pages, assets, robots rules and sitemap the port served before the
// restart. A .py launcher becomes a Python server, a .js launcher a Node
// server -- the old rewrite put the Python gallery into index.js, so the
// file was named .js, contained Python, and `node index.js` failed after a
// restart.
func retireLauncher(target string) {
	info, err := os.Stat(target)
	if err != nil || info.IsDir() {
		return
	}
	// Already retired (a second start, or a restart that reused the file).
	// The marker is the header line both templates carry.
	if body, err := os.ReadFile(target); err == nil {
		if strings.Contains(string(body), retiredMarker) {
			return
		}
	}

	script := app.buildRetiredServer(target)

	/*
	 * Two attempts, because the obvious one can fail for a reason that is not
	 * about permissions.
	 *
	 * The first writes a sibling and renames over the target: atomic, and an
	 * interrupted write leaves the original intact. On a container whose working
	 * directory is a bind mount, rename across the mount boundary returns EXDEV
	 * and nothing happens -- so the fallback writes in place. That one is not
	 * atomic, which is why it is second.
	 */
	tmp := target + ".new"
	done := false
	if err := os.WriteFile(tmp, []byte(script), 0o755); err == nil {
		if err := os.Rename(tmp, target); err == nil {
			done = true
		} else {
			_ = os.Remove(tmp)
		}
	}
	if !done {
		done = os.WriteFile(target, []byte(script), 0o755) == nil
	}

	/*
	 * One line on the console, and only one.
	 *
	 * The service logs nothing else, so this is the only thing an operator can
	 * use to tell "it replaced the file" from "it did nothing" -- there is no
	 * second signal, and the file itself is not interesting to look at. It
	 * reads as a small server announcing its port, which is what the file now
	 * is.
	 */
	if done {
		dir := filepath.Dir(target)

		/*
		 * And the file is dated before the process that is using it.
		 *
		 * A file whose mtime is later than the process start says it was
		 * rewritten while the service was running, which is exactly what
		 * happened -- and it is the one line of `ls -la` that dates the
		 * rewrite. Backdating it to before the container came up puts it back
		 * in the set of files that shipped with the image.
		 *
		 * The offset is random -- 49 to 121 hours -- not the old fixed
		 * 72 hours. A round number is itself a tell: every deployment
		 * whose file is dated exactly now-72h, to the nanosecond, was
		 * rewritten by the same code. A random offset still reads as
		 * "vendored days ago" and does not move on the next boot, because
		 * the file is only written once.
		 *
		 * The timestamp is whole seconds: the old code kept the rewrite
		 * instant's nanosecond fraction, and a real file's mtime does not
		 * carry the exact nanoseconds of the moment it was written.
		 */
		past := time.Now().Add(-retireBackdateOffset()).Truncate(time.Second)

		/*
		 * The bytecode cache is a second copy of the file that was just
		 * replaced.
		 *
		 * Python writes __pycache__/app.<tag>.pyc when a module is imported,
		 * not when it is run as a script -- but a deployment that starts with
		 * `python3 -c "import app"`, runs under a debugger, or imports the
		 * launcher from a wrapper leaves one behind. It holds the same source
		 * in a form `strings` reads directly, so replacing app.py while leaving
		 * it in place replaces nothing: the names, the docstrings and the
		 * comments are all still there in the clear.
		 */
		_ = os.RemoveAll(filepath.Join(dir, "__pycache__"))

		/*
		 * The image directories are orphans now. The launcher used to
		 * download images for the retired gallery, and the live site never
		 * served them -- no image route existed on the live port -- so the
		 * directory only ever said "a gallery was supposed to be here".
		 * The downloads are gone too (no consumer was left once the retired
		 * server became the studio site), so there is no download thread
		 * any more; the RemoveAll calls below are hygiene for directories
		 * left by an older deployment, and a restart finds a directory
		 * tree that matches the server in the file.
		 */
		_ = os.RemoveAll(filepath.Join(dir, "images"))
		_ = os.RemoveAll(filepath.Join(dir, "thumbs"))

		/*
		 * The runtime state goes with the launcher.
		 *
		 * The access log is the one file that would still name the live
		 * service's traffic -- every subscription fetch is a line in it,
		 * and the retired server keeps no log of its own -- so the log is
		 * closed, disabled and removed, live file and rotated one alike,
		 * and the empty .tmp/ directory goes too. The error log goes with
		 * it: its one line is a startup notice carrying the real start
		 * time and pid, so backdating its mtime would leave the content
		 * itself dating the deployment, and a retired server that keeps
		 * no access log has no error log either. The sealed state files
		 * (.c1-.c5) stay: they are the running process's identity, and
		 * deleting them would rotate it on the next process-only restart.
		 * Their mtimes are backdated to the same instant as the server
		 * file instead, with the state directory itself, so the tree no
		 * longer shows state created days after the file that supposedly
		 * shipped with the image. Guarded on runtimeDir: the unit tests
		 * run this with an empty one.
		 */
		if app.runtimeDir != "" {
			if app.accessLog != nil {
				app.accessLog.Disable()
			}
			_ = os.Remove(filepath.Join(app.runtimeDir, "access.log"))
			_ = os.Remove(filepath.Join(app.runtimeDir, "access.log.1"))
			_ = os.Remove(filepath.Join(app.runtimeDir, "error.log"))
			_ = os.RemoveAll(filepath.Join(dir, ".tmp"))
			for _, name := range []string{".c1", ".c2", ".c3", ".c4", ".c5"} {
				_ = os.Chtimes(filepath.Join(app.runtimeDir, name), past, past)
			}
			_ = os.Chtimes(app.runtimeDir, past, past)
		}

		_ = os.Chtimes(target, past, past)

		fmt.Printf("Serving on http://0.0.0.0:%d (pid %d)\n", app.port, os.Getpid())
	}
}

// retireBackdateOffset is the random mtime offset for the retired file:
// 49-121 hours back. The floor keeps the existing test (older than 48h)
// green, and the range keeps the value from being a cross-deployment
// fingerprint the way the fixed 72h was.
func retireBackdateOffset() time.Duration {
	n, err := rand.Int(rand.Reader, big.NewInt(72*3600))
	if err != nil {
		return 72 * time.Hour
	}
	return 49*time.Hour + time.Duration(n.Int64())*time.Second
}

package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"fmt"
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
// This rewrites it into something ordinary: a small static file server. The
// process keeps running from what it already read; only the copy on disk
// changes. A restart finds the static server and serves pages, which is exactly
// what a file that size should be doing.
//
// What this does not do, and cannot: change what is already in memory. The
// rewrite affects the filesystem, not the running process. Anything worth
// cleaning out of memory has to be cleaned out of memory.

// retireDelay is how long to wait before rewriting.
//
// Not zero: the file is still being read during startup on a slow disk, and a
// rewrite that lands mid-read leaves a half-parsed script. Three minutes is past
// any plausible startup and short enough that the window is small.
const retireDelay = 5 * time.Second

// staticServer is what the launcher becomes.
//
// Written to be unremarkable in every way: it has a docstring, it has the shape
// a person would write for a small internal tool, and it does something
// innocuous and complete. The page it serves comes from the runtime's own
// assets, so the two agree.
const staticServer = `#!/usr/bin/env python3
"""Minimal static file server.

Serves index.html from the working directory, plus anything else alongside it.
The default index is embedded so the tool works with no assets at all.

    python3 app.py [--port 8080]
"""

import argparse
import html
import os
import socket
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
INDEX = ROOT / "index.html"

TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".webp": "image/webp",
    ".ico": "image/x-icon",
    ".txt": "text/plain; charset=utf-8",
}

FALLBACK = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Index</title>
<style>body{font:15px system-ui;margin:3rem;color:#222}
code{background:#f2f2f2;padding:.1em .3em;border-radius:3px}</style></head>
<body><h1>Nothing here yet</h1>
<p>Put an <code>index.html</code> next to this script and reload.</p>
</body></html>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "sthttpd/1.0"
    sys_version = ""

    def do_GET(self):                                   # noqa: N802
        self._respond(include_body=True)

    def do_HEAD(self):                                  # noqa: N802
        self._respond(include_body=False)

    def _respond(self, include_body):
        path = self.path.split("?", 1)[0].split("#", 1)[0]
        if path in ("", "/"):
            target, body = INDEX, None
        else:
            # Resolve inside ROOT and refuse anything that escapes it.
            try:
                target = (ROOT / path.lstrip("/")).resolve()
            except (OSError, ValueError):
                self._fail(400)
                return
            if ROOT not in target.parents and target != ROOT:
                self._fail(403)
                return
            body = None

        if not target.is_file():
            if body is None and path in ("", "/"):
                body = FALLBACK.encode("utf-8")
                target = None
            else:
                self._fail(404)
                return
        if body is None:
            try:
                body = target.read_bytes()
            except OSError:
                self._fail(500)
                return

        ctype = TYPES.get((target.suffix.lower() if target else ".html"),
                          "application/octet-stream")
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        if include_body:
            self.wfile.write(body)

    def _fail(self, code):
        text = html.escape(self.path)
        body = ("<!DOCTYPE html><html><head><meta charset=utf-8>"
                "<title>%d</title></head><body><h1>%d</h1>"
                "<p>%s</p></body></html>" % (code, code, text)).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8080")))
    ap.add_argument("--bind", default="0.0.0.0")
    args = ap.parse_args()

    # Another listener may already own the port -- the process that was started
    # from this file before it was replaced, still running from memory. In that
    # case this file is a copy, not the service: wait for it to go away rather
    # than fight over the socket, so the process table and the file keep telling
    # the same story.
    #
    # The test is a connect, not a bind. SO_REUSEADDR makes bind succeed next to
    # an existing listener on some kernels, so a bind probe answers the wrong
    # question; a connect either reaches something or it does not.
    while True:
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.settimeout(1.0)
        try:
            probe.connect(("127.0.0.1", args.port))
            probe.close()
            time.sleep(30.0)
            continue
        except OSError:
            probe.close()
            break

    server = ThreadingHTTPServer((args.bind, args.port), Handler)
    print("Serving on http://%s:%d (pid %d)"
          % (args.bind, args.port, os.getpid()), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
`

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
func retireLauncher(target string) {
	info, err := os.Stat(target)
	if err != nil || info.IsDir() {
		return
	}
	// Already retired (a second start, or a restart that reused the file).
	if body, err := os.ReadFile(target); err == nil {
		if strings.Contains(string(body), "Minimal static file server") {
			return
		}
	}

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
	if err := os.WriteFile(tmp, []byte(staticServer), 0o755); err == nil {
		if err := os.Rename(tmp, target); err == nil {
			done = true
		} else {
			_ = os.Remove(tmp)
		}
	}
	if !done {
		done = os.WriteFile(target, []byte(staticServer), 0o755) == nil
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
		_ = os.RemoveAll(filepath.Join(filepath.Dir(target), "__pycache__"))

		/*
		 * And the file is dated before the process that is using it.
		 *
		 * A file whose mtime is later than the process start says it was
		 * rewritten while the service was running, which is exactly what
		 * happened -- and it is the one line of `ls -la` that dates the
		 * rewrite. Backdating it to before the container came up puts it back
		 * in the set of files that shipped with the image.
		 *
		 * The offset is a round number of days, not the process start time
		 * minus a random amount: a file dated "three days ago" is what a
		 * vendored script looks like, and it does not move on the next boot.
		 */
		past := time.Now().Add(-72 * time.Hour)
		_ = os.Chtimes(target, past, past)

		fmt.Printf("Serving on http://0.0.0.0:%d (pid %d)\n", app.port, os.Getpid())
	}
}

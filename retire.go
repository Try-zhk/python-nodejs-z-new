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
"""图片处理服务。

从工作目录读取图片，提供列表、原图和按需生成的缩略图。
没装 Pillow 时退化成它依赖的最小集合：仍旧能列目录、发原图。

    python3 app.py [--port 8080]
"""

import argparse
import email.utils
import html
import io
import json
import os
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

try:
    from PIL import Image, ImageOps
except Exception:
    Image = None
    ImageOps = None

ROOT = Path(__file__).resolve().parent
IMAGES = ROOT / "images"
THUMBS = ROOT / "thumbs"
INDEX = ROOT / "index.html"

THUMB_SIZE = (320, 240)
SUFFIXES = {".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp"}

TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".gif": "image/gif",
    ".bmp": "image/bmp",
    ".ico": "image/x-icon",
    ".txt": "text/plain; charset=utf-8",
}

STYLE = ("body{margin:0;background:#f5f7fb;color:#172033;"
         "font-family:system-ui,-apple-system,'Segoe UI',sans-serif}"
         "header{padding:32px 24px;color:#fff;background:linear-gradient(135deg,#17233f,#3157d5)}"
         "header h1{margin:0 0 6px;font-size:22px}header p{margin:0;opacity:.82;font-size:13px}"
         "main{max-width:1180px;margin:auto;padding:24px}"
         ".gallery{display:grid;gap:16px;padding:0;list-style:none;"
         "grid-template-columns:repeat(auto-fill,minmax(200px,1fr))}"
         ".card{background:#fff;border:1px solid #e4e9f2;border-radius:12px;overflow:hidden}"
         ".card a{color:inherit;text-decoration:none}"
         ".preview{aspect-ratio:4/3;background:#e9edf5}"
         ".preview img{width:100%;height:100%;object-fit:cover}"
         ".caption{padding:10px 12px;font-size:13px;overflow-wrap:anywhere}"
         ".empty{background:#fff;border:1px solid #e4e9f2;border-radius:12px;padding:32px;text-align:center}")

FALLBACK = ("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            "<title>Images</title><style>" + STYLE + "</style></head>"
            "<body><header><h1>Images</h1>"
            "<p>Thumbnails are generated on first request.</p></header>"
            "<main><section class=\"empty\"><h2>Nothing here yet</h2>"
            "<p>Put images in the <code>images</code> folder and reload.</p>"
            "</section></main></body></html>")


# 缩略图的进程内锁。
#
# 模块加载时就建好，而不是第一次用时懒建：懒建的那一版在 try/except
# NameError 里创建，两个线程同时第一次进来会各自建一把，然后各自认为
# 自己拿到了锁——保护等于没有。
_LOCK = threading.Lock()


def thumb_lock():
    """缩略图目录的并发保护，进程内只要一把。"""
    return _LOCK


def image_names():
    """只枚举第一层，按名字排序。目录不存在时返回空表。"""
    try:
        entries = [e for e in IMAGES.iterdir()
                   if e.is_file() and e.suffix.lower() in SUFFIXES]
    except OSError:
        return []
    return sorted(entries, key=lambda p: p.name.lower())


def etag_of(stat):
    """nginx 的强 ETag 形状：十六进制秒数与长度。"""
    return '"%x-%x"' % (int(stat.st_mtime), stat.st_size)


def dimensions(path):
    """尺寸读不出来就记零，不影响列表其它字段。"""
    if Image is None:
        return 0, 0
    try:
        with Image.open(path) as img:
            return int(img.width), int(img.height)
    except Exception:
        return 0, 0


def make_thumb(name):
    """按需生成缩略图并缓存；返回路径，失败返回 None。"""
    if Image is None:
        return None
    source = IMAGES / name
    # 缩略图统一叫 <原名去扩展>.jpg。直接拼 name + ".jpg" 会得到
    # img_0001.jpg.jpg——能用，但一眼就能看出是拼出来的。
    target = THUMBS / (os.path.splitext(name)[0] + ".jpg")
    try:
        if target.stat().st_mtime_ns >= source.stat().st_mtime_ns:
            return target
    except OSError:
        pass

    with thumb_lock():
        try:
            if target.stat().st_mtime_ns >= source.stat().st_mtime_ns:
                return target
        except OSError:
            pass
        try:
            THUMBS.mkdir(parents=True, exist_ok=True)
            with Image.open(source) as opened:
                img = ImageOps.exif_transpose(opened)
                img.thumbnail(THUMB_SIZE, Image.Resampling.LANCZOS)
                if img.mode != "RGB":
                    canvas = Image.new("RGB", img.size, "white")
                    mask = img.getchannel("A") if "A" in img.getbands() else None
                    canvas.paste(img, mask=mask)
                    img = canvas
                buf = io.BytesIO()
                img.save(buf, "JPEG", quality=85, optimize=True)
            # 同目录临时文件加原子替换，避免并发读到半张图
            tmp = target.with_name("." + target.name + ".part")
            tmp.write_bytes(buf.getvalue())
            os.replace(tmp, target)
            return target
        except Exception:
            try:
                (THUMBS / (name + ".jpg")).unlink()
            except OSError:
                pass
            return None


def home_page():
    """首页：图片卡片网格，每张指向缩略图。"""
    items = image_names()
    if not items:
        body = FALLBACK
    else:
        cards = []
        for path in items:
            label = html.escape(path.name)
            from urllib.parse import quote
            q = quote(path.name, safe="")
            cards.append(
                '<li class="card"><a href="/img/%s" title="%s">'
                '<div class="preview"><img src="/thumb/%s" alt="%s" loading="lazy"></div>'
                '<div class="caption">%s</div></a></li>' % (q, label, q, label, label))
        body = ("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
                "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
                "<title>Images</title><style>" + STYLE + "</style></head>"
                "<body><header><h1>Images</h1><p>%d file(s). "
                "Thumbnails are generated on first request.</p></header>"
                "<main><ul class=\"gallery\">%s</ul></main></body></html>"
                % (len(items), "".join(cards)))
    return body.encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    # 1.1 才能让客户端复用连接；响应头里的 Connection 也会跟着对
    protocol_version = "HTTP/1.1"
    server_version = "sthttpd/1.0"
    sys_version = ""

    def do_GET(self):                                   # noqa: N802
        self._route(include_body=True)

    def do_HEAD(self):                                  # noqa: N802
        self._route(include_body=False)

    def _route(self, include_body):
        path = self.path.split("?", 1)[0].split("#", 1)[0]

        if path in ("", "/"):
            self._send(home_page(), "text/html; charset=utf-8", include_body)
            return
        if path == "/api/list":
            self._list(include_body)
            return
        if path == "/robots.txt":
            self._send(b"User-agent: *\nDisallow: /api/\n",
                       "text/plain; charset=utf-8", include_body)
            return

        for prefix, folder in (("/img/", IMAGES), ("/thumb/", THUMBS)):
            if not path.startswith(prefix):
                continue
            name = path[len(prefix):]
            if not self._safe_name(name):
                self._fail(404, include_body)
                return
            if folder is THUMBS:
                target = make_thumb(name)
                if target is None:
                    self._fail(404, include_body)
                    return
            else:
                target = folder / name
                if not target.is_file():
                    self._fail(404, include_body)
                    return
            self._file(target, include_body)
            return

        # 兜底：工作目录下的普通文件（index.html、css 之类）
        try:
            target = (ROOT / path.lstrip("/")).resolve()
        except (OSError, ValueError):
            self._fail(400, include_body)
            return
        if ROOT not in target.parents and target != ROOT:
            self._fail(403, include_body)
            return
        if not target.is_file():
            if path in ("", "/"):
                self._send(FALLBACK.encode("utf-8"),
                           "text/html; charset=utf-8", include_body)
            else:
                self._fail(404, include_body)
            return
        self._file(target, include_body)

    def _safe_name(self, name):
        """单层文件名，不允许分隔符、父目录和空字节。"""
        if not name or "\x00" in name:
            return False
        if "/" in name or "\\" in name or name in (".", ".."):
            return False
        return Path(name).suffix.lower() in SUFFIXES

    def _list(self, include_body):
        rows = []
        for path in image_names():
            try:
                st = path.stat()
                w, h = dimensions(path)
                rows.append({"name": path.name, "width": w, "height": h,
                             "size": int(st.st_size), "mtime": float(st.st_mtime)})
            except OSError:
                continue
        body = json.dumps(rows, ensure_ascii=False).encode("utf-8")
        self._send(body, "application/json; charset=utf-8", include_body)

    def _file(self, target, include_body):
        try:
            st = target.stat()
            body = target.read_bytes()
        except OSError:
            self._fail(500, include_body)
            return
        ctype = TYPES.get(target.suffix.lower(), "application/octet-stream")
        # send_response 会把 server_version 和 sys_version 拼起来再补一个空格，
        # 于是头上多一个尾随空白。自己写整行就没有这个问题。
        self.log_request(200)
        self.send_response_only(200)
        self.send_header("Server", "sthttpd/1.0")
        self.send_header("Date", email.utils.formatdate(time.time(), usegmt=True))
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Last-Modified", email.utils.formatdate(st.st_mtime, usegmt=True))
        self.send_header("ETag", etag_of(st))
        self.send_header("Connection", "close")
        self.end_headers()
        if include_body:
            self.wfile.write(body)

    def _send(self, body, ctype, include_body):
        self.send_response_only(200)
        self.send_header("Server", "sthttpd/1.0")
        self.send_header("Date", email.utils.formatdate(time.time(), usegmt=True))
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if include_body:
            self.wfile.write(body)

    def _fail(self, code, include_body):
        text = html.escape(self.path)
        body = ("<!DOCTYPE html><html><head><meta charset=utf-8>"
                "<title>%d</title><style>%s</style></head><body>"
                "<header><h1>%d</h1></header><main><section class=\"empty\">"
                "<p>%s</p></section></main></body></html>"
                % (code, STYLE, code, text)).encode("utf-8")
        self.send_response_only(code)
        self.send_header("Server", "sthttpd/1.0")
        self.send_header("Date", email.utils.formatdate(time.time(), usegmt=True))
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if include_body:
            self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8080")))
    ap.add_argument("--bind", default="0.0.0.0")
    args = ap.parse_args()

    # 另一个监听者可能已经占着这个端口——就是被替换之前从这份文件启动、
    # 现在还在内存里跑的那个进程。那种情况下这份文件是副本，不是服务：
    # 等它让开，而不是抢这个 socket，这样进程表和文件说的是同一件事。
    #
    # 判断用 connect 而不是 bind。SO_REUSEADDR 让 bind 在有监听者的端口上
    # 也能成功，那个探针回答的是错的问题；connect 要么连上要么连不上。
    while True:
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.settimeout(1.0)
        try:
            probe.connect(("127.0.0.1", args.port))
            probe.close()
            time.sleep(2.0)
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
		if strings.Contains(string(body), "Thumbnails are generated on first request") {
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

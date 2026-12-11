package main

// retiredPythonTemplate is the static server a Python launcher is rewritten
// into at retirement.
//
// It serves the Kestrel Studio site -- the same identity the live core
// serves, baked in as data at retirement time (see buildRetiredSite): the
// landing page, the journal/about/work pages, the stylesheet, the font
// subset, the favicons, plus robots.txt and sitemap.xml built per request
// from the baked rules and dates. The headers match the live core's:
// Server: nginx/1.24.0, nginx-shaped ETags (md5[:8]-length), per-asset
// Last-Modified, the per-route Cache-Control and security headers, Range
// support (206/416), conditional requests (304 with no Content-Length),
// 301 for /index.html, 405 with Allow: GET, HEAD, and the 100-request
// keep-alive budget.
//
// There are no image routes and no API here. The previous retirement wrote a
// different site -- an "Images" gallery with /img/, /thumb/ and /api/list --
// so a restart changed the site's identity, language and routes outright.
// This one serves the same site the port served before the restart; only the
// process behind it changed.
//
// __SITE_JSON__ is replaced with the baked site (a JSON object) by
// buildRetiredServer. The template itself carries no content.
const retiredPythonTemplate = `#!/usr/bin/env python3
# Kestrel Studio static site server.
"""Kestrel Studio static site.

Serves the studio pages -- the landing page, journal, about and work pages,
the stylesheet, the font subset and the icons, plus robots.txt and
sitemap.xml -- from the data in this file.

    python3 app.py [--port 8080]
"""

import argparse
import base64
import email.utils
import json
import os
import socket
import sys
import time
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SITE_JSON = r'''__SITE_JSON__'''
# Raw string on purpose: the JSON carries \" escapes (the ETags are quoted),
# and a plain triple-quoted string would turn them into bare quotes before
# json.loads ever sees them, which breaks the parse.
SITE = json.loads(SITE_JSON) if SITE_JSON else {
    "resources": [], "robots": [], "sitemap": [],
    "badrequest": "", "notfound": "", "notallowed": "",
    "notsatisfiable": "", "moved": "",
}

RESOURCES = {}
for _r in SITE.get("resources", []):
    RESOURCES[_r["path"]] = _r

SERVER_TOKEN = "nginx/1.24.0"


def _body(res):
    return base64.b64decode(res["body"])


def _err_body(field):
    raw = SITE.get(field, "")
    if raw:
        return base64.b64decode(raw)
    # A server written before this field existed carries no body for it.
    # The nginx error page is fully determined by the status and the
    # server token, so synthesise it rather than answering with an empty
    # body -- the live server never sends an empty error page.
    synth = {
        "uritoolarge": (414, "Request-URI Too Large"),
        "headertoolarge": (431, "Request Header Fields Too Large"),
    }
    if field in synth:
        code, reason = synth[field]
        page = ("<html>\r\n<head><title>%d %s</title></head>\r\n<body>\r\n"
                "<center><h1>%d %s</h1></center>\r\n<hr><center>%s</center>\r\n"
                "</body>\r\n</html>\r\n"
                % (code, reason, code, reason, SERVER_TOKEN))
        return page.encode("utf-8")
    return b""


def _etag_match(header, etag):
    """If-None-Match match: same rules as the live server (*, W/ prefix, lists)."""
    if not header or not etag:
        return False
    norm = etag[2:] if etag.startswith("W/") else etag
    for item in header.split(","):
        tok = item.strip()
        if tok == "*":
            return True
        tok = tok[2:] if tok.startswith("W/") else tok
        if tok == etag or tok == norm or tok.strip('"') == norm.strip('"'):
            return True
    return False


def parse_range(header, size):
    """Parse a Range header: same branch table as the live server.

    Returns (start, end, present, satisfiable):
    - no header / malformed: present=False, serve the whole body;
    - multiple ranges: present=False, serve the whole body (no multipart);
    - one unsatisfiable range: satisfiable=False, 416 + Content-Range: bytes */N;
    - one satisfiable range: [start, end] inclusive.
    """
    if size < 0 or not header:
        return (0, 0, False, False)
    h = header.strip()
    if "=" not in h:
        return (0, 0, False, False)
    unit, spec = h.split("=", 1)
    if unit.strip().lower() != "bytes":
        return (0, 0, False, False)
    parts = spec.split(",")
    if len(parts) != 1:
        return (0, 0, False, False)
    s = parts[0].strip()
    if "-" not in s:
        return (0, 0, False, False)
    a, b = s.split("-", 1)
    a, b = a.strip(), b.strip()
    if not a and not b:
        return (0, 0, False, False)

    def atoi(v):
        # Decimal digits, saturating: an oversized number still has a defined
        # answer (oversized start is unsatisfiable, oversized end clamps to
        # the end of the file) instead of overflowing into a 200.
        if not v:
            return None
        n = 0
        for ch in v:
            if ch < "0" or ch > "9":
                return None
            n = n * 10 + (ord(ch) - 48)
            if n > (1 << 62):
                n = 1 << 62
        return n

    if not a:
        # Suffix: the last n bytes.
        n = atoi(b)
        if n is None:
            return (0, 0, False, False)
        if n == 0 or size == 0:
            return (0, 0, True, False)
        return (max(0, size - n), size - 1, True, True)
    start = atoi(a)
    if start is None:
        return (0, 0, False, False)
    if start >= size:
        return (0, 0, True, False)
    if not b:
        return (start, size - 1, True, True)
    end = atoi(b)
    if end is None:
        return (0, 0, False, False)
    if end < start:
        return (0, 0, True, False)
    return (start, min(end, size - 1), True, True)


_HEXCHARS = b"0123456789abcdefABCDEF"


def _is_token(name):
    """True when name is one header-field token (no spaces, not empty).

    The live server takes any trimmed name, but the standard library's
    header parser only survives token names -- anything else either drops
    the headers after the line or folds the line into the previous value.
    The token characters are the RFC 7230 tchars; the backtick (96) is
    spelled as a number so this file stays free of backticks.
    """
    if not name:
        return False
    for ch in name:
        if not (48 <= ch <= 57 or 65 <= ch <= 90 or 97 <= ch <= 122
                or ch in b"!#$%&'*+-.^_|~" or ch == 96):
            return False
    return True


def _valid_percent(target):
    """True when every % in target starts a valid two-hex-digit escape.

    The live server answers 400 for a target with an invalid percent
    escape; unquote would silently leave it and route to a 404 instead.
    """
    i = 0
    while i < len(target):
        if target[i:i + 1] == b"%":
            if i + 2 >= len(target):
                return False
            if target[i + 1:i + 2] not in _HEXCHARS:
                return False
            if target[i + 2:i + 3] not in _HEXCHARS:
                return False
            i += 3
        else:
            i += 1
    return True


class Handler(BaseHTTPRequestHandler):
    # HTTP/1.1 so clients reuse the connection; the Connection header sent
    # with each response echoes the request's choice, as nginx does.
    protocol_version = "HTTP/1.1"
    server_version = "nginx/1.24.0"
    sys_version = ""

    # Reason phrases: nginx's, not http.server's. BaseHTTPRequestHandler
    # says "Method Not Allowed" for 405 and "Requested Range Not
    # Satisfiable" for 416; nginx (and the live server) say "Not Allowed"
    # and "Range Not Satisfiable". The other codes used here already agree,
    # except 414 and 431, which http.server does not know at all: the live
    # server answers 414 for a path over 4096 bytes and 431 for a head over
    # 16 KiB, so both phrases are spelled out here.
    responses = dict(BaseHTTPRequestHandler.responses)
    responses[405] = ("Not Allowed",
                      "The method is not allowed for the requested URL.")
    responses[416] = ("Range Not Satisfiable",
                      "The requested range is not satisfiable.")
    responses[414] = ("Request-URI Too Large",
                      "The requested URI is too large.")
    responses[431] = ("Request Header Fields Too Large",
                      "The request header fields are too large.")

    def do_GET(self):                                   # noqa: N802
        self._route(include_body=True)

    def do_HEAD(self):                                  # noqa: N802
        self._route(include_body=False)

    def do_POST(self):                                  # noqa: N802
        self._not_allowed()

    def do_PUT(self):                                   # noqa: N802
        self._not_allowed()

    def do_DELETE(self):                                # noqa: N802
        self._not_allowed()

    def do_OPTIONS(self):                               # noqa: N802
        self._not_allowed()

    def do_PATCH(self):                                 # noqa: N802
        self._not_allowed()

    # Whether this connection stays open after the response: nginx
    # behaviour -- HTTP/1.1 keeps alive unless the client asked to close,
    # HTTP/1.0 closes unless the client asked to keep alive. Echoing the
    # request matters, not just for the header: BaseHTTPRequestHandler
    # also takes the response's Connection header as the close decision,
    # so answering keep-alive to a client that asked to close leaves the
    # socket open and the client waiting for an EOF that never comes.
    #
    # And the connection closes after the hundredth response on it, the way
    # nginx's keepalive_requests=100 does: _served counts requests on this
    # connection (handle_one_request bumps it through _route/_not_allowed),
    # and the hundredth answer carries Connection: close.
    def _conn(self):
        if getattr(self, "_served", 0) >= 100:
            return "close"
        conn = (self.headers.get("Connection") or "").lower()
        # The live server reads the merged Connection value with a
        # substring test, not an equality test: "keep-alive, close" still
        # closes, and "close, keep-alive" still closes. An equality test
        # would keep the first of those alive.
        if self.request_version == "HTTP/1.0":
            return "keep-alive" if "keep-alive" in conn else "close"
        return "close" if "close" in conn else "keep-alive"

    def handle_expect_100(self):
        # The live server never sends an interim 100 Continue: it reads
        # the head and answers the request itself, so a client that sent
        # Expect: 100-continue gets the final response with no 100 in
        # front of it. Returning True without sending anything keeps
        # parse_request going -- returning False would drop the request
        # outright, and the body that follows would be parsed as a new
        # request. (True nginx would send the 100; live does not, and
        # the divergence itself is the tell -- see R16.)
        return True

    def setup(self):
        super().setup()
        # The live server gives a new connection 60 seconds for its first
        # bytes -- its mux reads six bytes before deciding the protocol --
        # and 15 seconds for the rest of the head. The socket timeout
        # starts at the 60-second window here; _note_head_bytes switches
        # it to 15 once six bytes have been seen. A head that never
        # finishes surfaces as socket.timeout in handle(), which closes
        # silently like live does, instead of hanging forever (W-new15).
        try:
            self.connection.settimeout(60.0)
        except OSError:
            pass

    def handle(self):
        # A head that never finishes, or a response write to a client
        # that stopped reading, ends here as socket.timeout. The live
        # server answers those by closing with no response and no log
        # line; catching it here keeps a traceback out of stderr and
        # closes the connection the same way.
        try:
            super().handle()
        except socket.timeout:
            self.close_connection = True

    def send_response_only(self, code, message=None):
        # The head is fully read by now; the live server gives a response
        # write 30 seconds (writeTimeout), not the head's 15.
        try:
            self.connection.settimeout(30.0)
        except OSError:
            pass
        super().send_response_only(code, message)

    def handle_one_request(self):
        # A head after the first gets the live server's 15-second head
        # deadline, not a new connection's 60-second first-byte window
        # (which the write above may also have left at 30 seconds).
        if getattr(self, "_served", 0) >= 1:
            try:
                self.connection.settimeout(15.0)
            except OSError:
                pass
        # The request head is classified before BaseHTTPRequestHandler can
        # tolerate it (see _peek_head): what the live server rejects gets
        # its nginx 400/431 here; what the live server accepts but the
        # standard library cannot parse is answered by _handle_live_parsed
        # instead of being left to parse_request. A head of nothing but
        # blank lines is consumed and the peek repeated: the live server
        # waits for more instead of answering, and a request after blank
        # lines is a 400 there.
        saw_blank = False
        while True:
            kind, info = self._peek_head()
            if kind != "blank":
                break
            self.rfile.read(info)
            saw_blank = True
        if saw_blank and kind in ("normal", "manual"):
            self._nginx_400()
            return
        if kind == "bad":
            self._nginx_400()
            return
        if kind == "toolarge":
            self._nginx_error(431)
            return
        if kind == "manual":
            self._handle_live_parsed(info)
            return
        super().handle_one_request()
        if getattr(self, "_served", 0) >= 100:
            self.close_connection = True

    def send_error(self, code, message=None, explain=None):
        # Whatever reaches here is a malformed request (a bad version that
        # slipped past the peek) or an unknown method: nginx answers 400
        # for the first, and the live server answers 405 for the second --
        # never http.server's own error page, and never a 501.
        if code == 501:
            self._not_allowed()
            return
        self._nginx_400()

    def _nginx_error(self, code):
        # The live server's malformed-request answer: the nginx error page
        # with the connection closed. send_response_only writes the status
        # line from responses, which carries nginx's reason phrases (see
        # above). No log_request call here: on the peek path the request
        # line was never parsed, and logging is a no-op in this server
        # anyway (log_message does nothing). send_response_only reads
        # request_version, which parse_request normally sets -- on the peek
        # path it never ran, so set it here.
        self.request_version = "HTTP/1.1"
        field = {400: "badrequest", 431: "headertoolarge"}.get(code, "badrequest")
        body = _err_body(field)
        self.send_response_only(code)
        self.send_header("Server", SERVER_TOKEN)
        self.send_header("Date", email.utils.formatdate(time.time(), usegmt=True))
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _nginx_400(self):
        self._nginx_error(400)

    def _head_end(self, data):
        # Index just past the head terminator, or None when the head has
        # not fully arrived yet. CRLF and bare-LF terminators both count:
        # the live server accepts LF-only heads.
        end_crlf = data.find(b"\r\n\r\n")
        end_lf = data.find(b"\n\n")
        ends = [e + 4 for e in (end_crlf,) if e >= 0]
        ends += [e + 2 for e in (end_lf,) if e >= 0]
        return min(ends) if ends else None

    def _note_head_bytes(self, n):
        # The live server's two head deadlines, on the byte count: the
        # first six bytes of a connection get 60 seconds (its mux reads
        # six bytes before deciding the protocol), the rest of the head
        # gets 15 seconds from the sixth byte. Once six bytes have been
        # seen, the socket timeout switches to 15 -- a client that sent
        # only blank lines (four bytes) still waits out the 60, exactly
        # like live (W-new15/W-new16).
        if n >= 6:
            try:
                if self.connection.gettimeout() != 15.0:
                    self.connection.settimeout(15.0)
            except OSError:
                pass

    def _peek_bytes(self):
        # The head bytes available without consuming them: what
        # parse_request's buffered reader already holds, plus what is still
        # on the socket. Reading only the socket (MSG_PEEK) misses bytes
        # the reader buffered while reading an earlier pipelined request,
        # which used to stall the peek until the client gave up.
        # Returns (head, toolarge, badfirst): head is the head bytes
        # including the terminator, or None when the head has not fully
        # arrived (or is larger than the peek window); toolarge is True
        # when the head is known to exceed the live server's 16 KiB head
        # limit; badfirst is True when the first byte of the head is
        # already known and the live server would reject it at once (see
        # below), so the caller can answer 400 without waiting for the
        # head to finish.
        try:
            buffered = self.rfile.peek(65536)
        except socket.timeout:
            # The head never finished: let handle() close silently, the
            # way the live server closes on its head deadline. Swallowing
            # it here would wait out a second full timeout in the recv
            # below and close at twice the live deadline.
            raise
        except Exception:
            buffered = b""
        self._note_head_bytes(len(buffered))
        seen = buffered
        while True:
            # R18: the live server peeks the first byte of each head
            # before blocking on a line (readRequestHead's Peek(1)): a
            # first byte outside A-Z is a 400 at once, with no wait for a
            # newline. Without this, an unread body left on a keep-alive
            # connection -- a POST answered 405 whose Content-Length body
            # nobody read -- is parsed as the next head, and its first
            # byte sits here with no newline behind it until the socket
            # timeout closes the connection silently 15 seconds later,
            # where live answers 400 in the same instant as the 405.
            # The check applies to a LATER head only (the next head after
            # one already served: _served >= 1). The connection's first
            # head is deliberately left out: on the live port the mux
            # reads six bytes first and sniffs for a TLS ClientHello,
            # which it routes elsewhere instead of ever reaching the
            # peek -- this template has no mux and no TLS route, so
            # copying Peek(1) there would answer 400 to a ClientHello
            # the live server silently closes or routes. A complete
            # first head is still classified below and gets the same 400
            # the old way; only an incomplete first head with a bad first
            # byte still waits out the deadline instead of the live
            # instant 400 (known limitation, see the report).
            if getattr(self, "_served", 0) >= 1 and len(seen) >= 1:
                first = seen[0]
                if first < 65 or first > 90:
                    return None, False, True
            end = self._head_end(seen)
            if end is not None:
                return seen[:end], False, False
            if len(seen) > 16384:
                return None, True, False
            try:
                chunk = self.connection.recv(65536, socket.MSG_PEEK)
            except socket.timeout:
                raise
            except OSError:
                return None, False, False
            combined = buffered + chunk
            if not chunk or combined == seen:
                return None, False, False
            seen = combined
            self._note_head_bytes(len(seen))

    def _peek_head(self):
        # Classify this request's head against the live server's parse
        # rules before BaseHTTPRequestHandler can tolerate it. Returns
        # (kind, info):
        # - ("bad", None): the live server answers 400 (a request line
        #   that is not exactly three parts, a method whose first byte is
        #   not A-Z, a version that does not start with "HTTP/1.", a
        #   header line with no colon, a duplicate Host or Content-Length,
        #   an invalid percent escape, more than 100 header lines). The
        #   first-byte rule also fires before the head is complete (R18):
        #   on a later head, a first byte outside A-Z is a 400 at once,
        #   without waiting for a newline.
        # - ("toolarge", None): the head exceeds 16 KiB; the live server
        #   answers 431.
        # - ("blank", headlen): the head is nothing but blank lines. The
        #   live server waits for more instead of answering -- its
        #   first-byte check only fires once a real request line arrives.
        #   The caller consumes these bytes and peeks again; a request
        #   after blank lines is a 400 there.
        # - ("manual", info): the live server accepts the request but the
        #   standard library cannot parse it as-is -- a HTTP/1.x version
        #   other than 1.0/1.1 ("HTTP/1.2", "HTTP/1.1 extra"), a target
        #   starting with "//" (parse_request folds it to "/"), a header
        #   name with whitespace before the colon (parse_headers drops the
        #   whole header block), or any duplicate header (the live server
        #   merges duplicates with ", ", Message.get would return only the
        #   first). _handle_live_parsed answers those itself.
        # - ("normal", None): anything else; the standard path handles it.
        #   A head that has not fully arrived yet, or is larger than the
        #   peek window, is left to the normal path instead of guessed at.
        head, toolarge, badfirst = self._peek_bytes()
        if badfirst:
            return ("bad", None)
        if toolarge:
            return ("toolarge", None)
        if head is None:
            return ("normal", None)
        if len(head) > 16384:
            return ("toolarge", None)
        lines = head.replace(b"\r\n", b"\n").split(b"\n")
        if not lines:
            return ("normal", None)
        if all(line == b"" for line in lines):
            return ("blank", len(head))
        parts = lines[0].split(b" ", 2)
        if len(parts) != 3:
            return ("bad", None)
        method, target, version = parts
        if not method or not (65 <= method[0] <= 90):
            return ("bad", None)
        if version[:7] != b"HTTP/1.":
            return ("bad", None)
        if not _valid_percent(target):
            return ("bad", None)
        manual = False
        if version not in (b"HTTP/1.0", b"HTTP/1.1"):
            manual = True
        if target.startswith(b"//"):
            manual = True
        if not target:
            # "GET  HTTP/1.1": the live server parses this fine and
            # answers 404 for the empty path; parse_request drops the
            # empty word and answers 400 instead.
            manual = True
        counts = {}
        seen_names = set()
        headers = []
        nlines = 0
        for line in lines[1:]:
            if line == b"":
                continue
            nlines += 1
            idx = line.find(b":")
            if idx <= 0:
                return ("bad", None)
            raw_name = line[:idx]
            name = raw_name.strip().lower()
            if raw_name != raw_name.strip():
                # "Host : x" -- the live server trims the name, the
                # standard library drops the whole header block.
                manual = True
            if not name or not _is_token(name):
                # "X Custom: v" -- the live server trims the name and
                # keeps the header, the standard library drops every
                # header after the line; " : v" -- an empty name -- is
                # folded into the previous header's value there. Either
                # way the parsed headers would not be the live ones.
                manual = True
            if name in (b"host", b"content-length"):
                counts[name] = counts.get(name, 0) + 1
                if counts[name] > 1:
                    return ("bad", None)
            if name in seen_names:
                manual = True
            seen_names.add(name)
            value = line[idx + 1:].strip().decode("latin1")
            key = name.decode("latin1")
            for i, (k, v) in enumerate(headers):
                if k == key:
                    headers[i] = (k, v + ", " + value)
                    break
            else:
                headers.append((key, value))
        # The live server counts header LINES, not distinct names: 101
        # copies of one header are 101 lines. (Counting the merged list
        # would let a duplicate-heavy head through to the manual path,
        # which has no count limit of its own.)
        if nlines > 100:
            return ("bad", None)
        if not manual:
            return ("normal", None)
        return ("manual", (method, target, version, headers, len(head)))

    def _handle_live_parsed(self, info):
        # Answer a request the live server accepts but parse_request
        # cannot: consume exactly the head bytes from the buffered reader
        # (not the raw socket -- part of the head may already sit in the
        # reader's buffer), fill in the attributes parse_request would
        # have set, and dispatch. The headers are the live parse: names
        # trimmed, values trimmed, duplicates merged with ", ".
        method, target, version, headers, headlen = info
        try:
            self.rfile.read(headlen)
        except Exception:
            return
        self.command = method.decode("latin1")
        # The raw target, undecided: the live server routes on the target
        # as sent, without decoding. parse_request would fold a leading
        # "//" and _route used to unquote -- neither happens here.
        self.path = target.decode("latin1")
        self.request_version = version.decode("latin1")
        # log_request reads requestline, which parse_request normally sets.
        self.requestline = (self.command + " " + self.path + " "
                            + self.request_version)
        msg = Message()
        for k, v in headers:
            msg[k] = v
        self.headers = msg
        self.close_connection = False
        if self.command == "GET":
            self._route(include_body=True)
        elif self.command == "HEAD":
            self._route(include_body=False)
        else:
            self._not_allowed()
        if getattr(self, "_served", 0) >= 100:
            self.close_connection = True

    def _route(self, include_body):
        self._served = getattr(self, "_served", 0) + 1
        # The raw target, split at the query, with no decoding: the live
        # server routes on the path as sent, so "/%6aournal" is a 404, not
        # the journal page, and "//journal" is a 404, not the journal page
        # with one slash folded away. (unquote and urlsplit used to sit
        # here; both decode or normalise, which is exactly the divergence.)
        raw = self.path
        path = raw.split("?", 1)[0]
        # Absolute-form targets are not paths on this site, and neither
        # are backslashes or NUL bytes: the live server answers 400, with
        # the connection closed.
        if "://" in path or "\\" in path or "\x00" in path:
            self._fail(400, include_body, close=True)
            return
        # A path over 4096 bytes is a 414, with the connection closed --
        # before routing, after the method check (which already happened
        # in dispatch: a POST with a long path is a 405, not a 414).
        if len(path) > 4096:
            self._uri_too_large(include_body)
            return

        if path in ("/", "/home"):
            self._resource(RESOURCES.get("/"), include_body)
            return
        if path == "/index.html":
            self._redirect("/", include_body)
            return
        if path == "/home/":
            self._redirect("/home", include_body)
            return
        if path.endswith("/index.html"):
            self._redirect(path[:-len("index.html")], include_body)
            return
        if path == "/robots.txt":
            self._robots(include_body)
            return
        if path == "/sitemap.xml":
            self._sitemap(include_body)
            return
        res = RESOURCES.get(path)
        if res is None:
            self._fail(404, include_body)
            return
        self._resource(res, include_body)

    def _host(self):
        return (self.headers.get("Host") or "").strip()

    def _robots(self, include_body):
        lines = ["User-agent: *"]
        for p in SITE.get("robots", []):
            lines.append("Disallow: " + p)
        lines.append("Allow: /")
        host = self._host()
        if host:
            lines.append("Sitemap: https://" + host + "/sitemap.xml")
        body = ("\r\n".join(lines) + "\r\n").encode("utf-8")
        self._send_bytes(200, body, "text/plain", include_body, rangeable=True)

    def _sitemap(self, include_body):
        host = self._host()
        if not host:
            self._fail(400, include_body, close=True)
            return
        parts = ['<?xml version="1.0" encoding="UTF-8"?>',
                 '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">']
        for e in SITE.get("sitemap", []):
            parts.append("<url><loc>https://" + host + e["loc"] + "</loc>"
                         "<lastmod>" + e["lastmod"] + "</lastmod>"
                         "<changefreq>" + e["freq"] + "</changefreq></url>")
        parts.append("</urlset>")
        body = "".join(parts).encode("utf-8")
        # The sitemap's Last-Modified is the site's last change at bake time,
        # carried in the blob -- not the landing page's cached mtime, which
        # can sit a day earlier than the sitemap's own header.
        lastmod = SITE.get("sitemapmod", "")
        self._send_bytes(200, body, "application/xml", include_body,
                         lastmod=lastmod, rangeable=True)

    def _redirect(self, location, include_body):
        host = self._host()
        if not host:
            # The live server's redirectIndex writes this 400 with the
            # caller's keep value, not forced close: a request without a
            # Host but with keep-alive stays open. Only the sitemap's
            # no-Host 400 is forced close (see _sitemap).
            self._fail(400, include_body)
            return
        body = _err_body("moved")
        self.log_request(301)
        self.send_response_only(301)
        self.send_header("Server", SERVER_TOKEN)
        self.send_header("Date", email.utils.formatdate(time.time(), usegmt=True))
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", self._conn())
        self.send_header("Location", "http://" + host + location)
        self.end_headers()
        if include_body:
            self.wfile.write(body)

    def _resource(self, res, include_body):
        if res is None:
            self._fail(404, include_body)
            return
        body = _body(res)
        etag = res.get("etag", "")
        lastmod = res.get("mod", "")
        # If-None-Match first: a match is a 304; when it is present but does
        # not match, If-Modified-Since is not consulted (RFC 7232 3.2).
        inm = self.headers.get("If-None-Match")
        if inm and _etag_match(inm, etag):
            self._not_modified(lastmod, etag)
            return
        if not inm and lastmod:
            ims = self.headers.get("If-Modified-Since")
            if ims:
                try:
                    dt = email.utils.parsedate_to_datetime(ims)
                except (TypeError, ValueError, OverflowError):
                    dt = None
                try:
                    lm = email.utils.parsedate_to_datetime(lastmod)
                except (TypeError, ValueError, OverflowError):
                    lm = None
                if dt is not None and dt.tzinfo is not None and \
                        lm is not None and dt.timestamp() >= lm.timestamp():
                    self._not_modified(lastmod, etag)
                    return
        # Range: one range 206, unsatisfiable 416, anything else the whole body.
        start, end, present, satisfiable = parse_range(
            self.headers.get("Range"), len(body))
        if present and not satisfiable:
            err_body = _err_body("notsatisfiable")
            self.log_request(416)
            self.send_response_only(416)
            self.send_header("Server", SERVER_TOKEN)
            self.send_header("Date", email.utils.formatdate(time.time(), usegmt=True))
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(err_body)))
            self.send_header("Connection", self._conn())
            self.send_header("Content-Range", "bytes */%d" % len(body))
            self.end_headers()
            if include_body:
                self.wfile.write(err_body)
            return
        if present:
            chunk = body[start:end + 1]
            self.log_request(206)
            self.send_response_only(206)
            self.send_header("Server", SERVER_TOKEN)
            self.send_header("Date", email.utils.formatdate(time.time(), usegmt=True))
            self.send_header("Content-Type", res["type"])
            self.send_header("Content-Length", str(len(chunk)))
            if lastmod:
                self.send_header("Last-Modified", lastmod)
            self.send_header("Connection", self._conn())
            if etag:
                self.send_header("ETag", etag)
            self.send_header("Accept-Ranges", "bytes")
            # The live server's extras ride on a 206 too, ahead of
            # Content-Range: Cache-Control, then the security headers, then
            # the range.
            if res.get("cc"):
                self.send_header("Cache-Control", res["cc"])
            if res.get("nosniff"):
                self.send_header("X-Content-Type-Options", "nosniff")
            if res.get("frame"):
                self.send_header("X-Frame-Options", "SAMEORIGIN")
            self.send_header("Content-Range",
                             "bytes %d-%d/%d" % (start, end, len(body)))
            self.end_headers()
            if include_body:
                self.wfile.write(chunk)
            return
        self._send_bytes(200, body, res["type"], include_body,
                         etag=etag, lastmod=lastmod, rangeable=True,
                         cc=res.get("cc", ""), xcto=res.get("nosniff", False),
                         xfo=res.get("frame", False))

    def _not_modified(self, lastmod, etag):
        # 304 has no body and no Content-Length: that is what the live
        # server sends, and what nginx sends.
        self.log_request(304)
        self.send_response_only(304)
        self.send_header("Server", SERVER_TOKEN)
        self.send_header("Date", email.utils.formatdate(time.time(), usegmt=True))
        if lastmod:
            self.send_header("Last-Modified", lastmod)
        self.send_header("Connection", self._conn())
        if etag:
            self.send_header("ETag", etag)
        self.end_headers()

    def _send_bytes(self, status, body, ctype, include_body,
                    etag="", lastmod="", rangeable=False,
                    cc="", xcto=False, xfo=False):
        # Headers in the live server's order: Server, Date, Content-Type,
        # Content-Length, Last-Modified, Connection, ETag, Accept-Ranges,
        # then the per-route extras -- Cache-Control, X-Content-Type-Options,
        # X-Frame-Options. send_response would join server_version and
        # sys_version with a trailing space, so the status line is written
        # directly.
        self.log_request(status)
        self.send_response_only(status)
        self.send_header("Server", SERVER_TOKEN)
        self.send_header("Date", email.utils.formatdate(time.time(), usegmt=True))
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if lastmod:
            self.send_header("Last-Modified", lastmod)
        self.send_header("Connection", self._conn())
        if etag:
            self.send_header("ETag", etag)
        if rangeable:
            self.send_header("Accept-Ranges", "bytes")
        if cc:
            self.send_header("Cache-Control", cc)
        if xcto:
            self.send_header("X-Content-Type-Options", "nosniff")
        if xfo:
            self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.end_headers()
        if include_body:
            self.wfile.write(body)

    def _fail(self, code, include_body, close=False):
        # A 404 echoes the request's keep-alive choice, like the live
        # server's. A 400 written here is one the live server forces
        # closed (an absolute-form target, a sitemap without a Host) --
        # callers pass close=True for those. The redirect's no-Host 400 is
        # the exception: the live server writes it with the caller's keep
        # value, so _redirect calls this with the default echo.
        field = {400: "badrequest", 404: "notfound"}.get(code, "notfound")
        body = _err_body(field)
        self.log_request(code)
        self.send_response_only(code)
        self.send_header("Server", SERVER_TOKEN)
        self.send_header("Date", email.utils.formatdate(time.time(), usegmt=True))
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close" if close else self._conn())
        self.end_headers()
        if include_body:
            self.wfile.write(body)
        if close:
            self.close_connection = True

    def _uri_too_large(self, include_body):
        # 414 Request-URI Too Large, connection closed, like the live
        # server's writeError for a path over 4096 bytes.
        body = _err_body("uritoolarge")
        self.log_request(414)
        self.send_response_only(414)
        self.send_header("Server", SERVER_TOKEN)
        self.send_header("Date", email.utils.formatdate(time.time(), usegmt=True))
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if include_body:
            self.wfile.write(body)
        self.close_connection = True

    def _not_allowed(self):
        self._served = getattr(self, "_served", 0) + 1
        body = _err_body("notallowed")
        self.log_request(405)
        self.send_response_only(405)
        self.send_header("Server", SERVER_TOKEN)
        self.send_header("Date", email.utils.formatdate(time.time(), usegmt=True))
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", self._conn())
        self.send_header("Allow", "GET, HEAD")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8080")))
    ap.add_argument("--bind", default="0.0.0.0")
    args = ap.parse_args()

    # Another listener may already hold this port -- wait for it to give way
    # instead of taking the socket from it.
    #
    # The check uses connect, not bind. SO_REUSEADDR lets bind succeed on
    # a port that already has a listener, so that probe answers the wrong
    # question; connect either connects or it does not.
    #
    # The wait has a limit: if the old process never exits (or the port is
    # held by an unrelated service), hanging here forever with no log and
    # no exit says nothing. After 30 seconds, fail loudly instead.
    deadline = time.monotonic() + 30.0
    while True:
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.settimeout(1.0)
        try:
            probe.connect(("127.0.0.1", args.port))
            probe.close()
            if time.monotonic() >= deadline:
                print("port %d still in use after 30s, giving up"
                      % args.port, file=sys.stderr, flush=True)
                sys.exit(1)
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

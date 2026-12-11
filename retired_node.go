package main

// retiredJSTemplate is the static server a Node launcher is rewritten into
// at retirement: the same Kestrel Studio site the Python template serves,
// the same baked data, the same headers. The old retirement wrote the
// Python gallery server into index.js, so the file was named .js, contained
// Python, and `node index.js` could not parse it after a restart. A .js
// launcher now retires into a .js server.
//
// __SITE_JSON__ is replaced with the baked site (a JSON object) by
// buildRetiredServer.
const retiredJSTemplate = `'use strict';
// Kestrel Studio static site server.
//
// Serves the studio pages -- the landing page, journal, about and work
// pages, the stylesheet, the font subset and the icons, plus robots.txt
// and sitemap.xml -- from the data in this file.
//
//   node index.js [--port 8080]

const net = require('net');

const SITE = JSON.parse(String.raw` + "`__SITE_JSON__`" + `);
// String.raw on purpose: the JSON carries \" escapes (the ETags are quoted),
// and a plain template literal would turn them into bare quotes before
// JSON.parse ever sees them, which breaks the parse.
const RESOURCES = new Map((SITE.resources || []).map((r) => [r.path, r]));
const SERVER_TOKEN = 'nginx/1.24.0';

function bodyOf(res) {
  return Buffer.from(res.body, 'base64');
}

function errBody(field) {
  const raw = SITE[field] || '';
  if (raw) return Buffer.from(raw, 'base64');
  // A server written before this field existed carries no body for it. The
  // nginx error page is fully determined by the status and the server
  // token, so synthesise it rather than answering with an empty body --
  // the live server never sends an empty error page.
  const synth = {
    uritoolarge: [414, 'Request-URI Too Large'],
    headertoolarge: [431, 'Request Header Fields Too Large'],
  };
  if (synth[field]) {
    const [code, reason] = synth[field];
    return Buffer.from(
      '<html>\r\n<head><title>' + code + ' ' + reason + '</title></head>\r\n<body>\r\n' +
      '<center><h1>' + code + ' ' + reason + '</h1></center>\r\n<hr><center>' +
      SERVER_TOKEN + '</center>\r\n</body>\r\n</html>\r\n', 'utf-8');
  }
  return Buffer.alloc(0);
}

// If-None-Match match: same rules as the live server (*, W/ prefix, lists).
function etagMatch(header, etag) {
  if (!header || !etag) return false;
  const norm = etag.startsWith('W/') ? etag.slice(2) : etag;
  for (const item of header.split(',')) {
    let tok = item.trim();
    if (tok === '*') return true;
    if (tok.startsWith('W/')) tok = tok.slice(2);
    if (tok === etag || tok === norm || tok.replace(/"/g, '') === norm.replace(/"/g, '')) return true;
  }
  return false;
}

// Parse a Range header: same branch table as the live server.
// Returns { start, end, present, satisfiable }.
function parseRange(header, size) {
  if (size < 0 || !header) return { start: 0, end: 0, present: false, satisfiable: false };
  const h = header.trim();
  if (!h.includes('=')) return { start: 0, end: 0, present: false, satisfiable: false };
  const [unit, spec] = h.split('=', 2);
  if (unit.trim().toLowerCase() !== 'bytes') return { start: 0, end: 0, present: false, satisfiable: false };
  const parts = spec.split(',');
  if (parts.length !== 1) return { start: 0, end: 0, present: false, satisfiable: false };
  const s = parts[0].trim();
  if (!s.includes('-')) return { start: 0, end: 0, present: false, satisfiable: false };
  const [a, b] = s.split('-', 2).map((x) => x.trim());
  if (!a && !b) return { start: 0, end: 0, present: false, satisfiable: false };

  // Decimal digits, saturating: an oversized number still has a defined
  // answer (oversized start is unsatisfiable, oversized end clamps to the
  // end of the file) instead of overflowing into a 200.
  function atoi(v) {
    if (!v) return null;
    let n = 0;
    for (const ch of v) {
      if (ch < '0' || ch > '9') return null;
      n = n * 10 + (ch.charCodeAt(0) - 48);
      if (n > (1 << 62)) n = 1 << 62;
    }
    return n;
  }

  if (!a) {
    const n = atoi(b);
    if (n === null) return { start: 0, end: 0, present: false, satisfiable: false };
    if (n === 0 || size === 0) return { start: 0, end: 0, present: true, satisfiable: false };
    return { start: Math.max(0, size - n), end: size - 1, present: true, satisfiable: true };
  }
  const start = atoi(a);
  if (start === null) return { start: 0, end: 0, present: false, satisfiable: false };
  if (start >= size) return { start: 0, end: 0, present: true, satisfiable: false };
  if (!b) return { start, end: size - 1, present: true, satisfiable: true };
  const end = atoi(b);
  if (end === null) return { start: 0, end: 0, present: false, satisfiable: false };
  if (end < start) return { start: 0, end: 0, present: true, satisfiable: false };
  return { start, end: Math.min(end, size - 1), present: true, satisfiable: true };
}

function httpDate(d) {
  return d.toUTCString();
}

// Reason phrases: nginx's, not Node's http.STATUS_CODES. Node says
// "Method Not Allowed" for 405; nginx (and the live server) say
// "Not Allowed". The other codes used here already agree, but the table
// is written out so no status can silently drift.
const REASONS = {
  200: 'OK',
  206: 'Partial Content',
  301: 'Moved Permanently',
  304: 'Not Modified',
  400: 'Bad Request',
  404: 'Not Found',
  405: 'Not Allowed',
  414: 'Request-URI Too Large',
  416: 'Range Not Satisfiable',
  431: 'Request Header Fields Too Large',
};

// True when every % in s starts a valid two-hex-digit escape. The live
// server answers 400 for a target with an invalid percent escape; the
// router below would answer 404 instead.
function validPercent(s) {
  for (let i = 0; i < s.length; i++) {
    if (s[i] === '%') {
      if (i + 2 >= s.length) return false;
      if (!/[0-9a-fA-F]/.test(s[i + 1])) return false;
      if (!/[0-9a-fA-F]/.test(s[i + 2])) return false;
      i += 2;
    }
  }
  return true;
}

// True when the raw headers carry a duplicate Host or Content-Length.
// The live server answers 400 for those; Node's parser lets them through
// to the handler.
function hasDuplicateHostOrLength(req) {
  const seen = new Set();
  const raw = req.rawHeaders || [];
  for (let i = 0; i + 1 < raw.length; i += 2) {
    const name = String(raw[i]).toLowerCase();
    if (name === 'host' || name === 'content-length') {
      if (seen.has(name)) return true;
      seen.add(name);
    }
  }
  return false;
}

// Headers in the live server's order: Server, Date, Content-Type,
// Content-Length, Last-Modified, Connection, ETag, Accept-Ranges, then the
// per-route extras -- Cache-Control, X-Content-Type-Options,
// X-Frame-Options -- and finally any routing extra (Location,
// Content-Range, Allow). The Connection header echoes the request's
// choice, as nginx does: HTTP/1.1 keeps alive unless the client asked to
// close, HTTP/1.0 closes unless the client asked to keep alive. And the
// connection closes after the hundredth response on it, the way nginx's
// keepalive_requests=100 does: the request handler counts requests per
// socket, and the hundredth answer carries Connection: close.
function keepAlive(req) {
  const c = (req.headers.connection || '').toLowerCase();
  if ((req.socket._served || 0) >= 100) return false;
  // The live server reads the merged Connection value with a substring
  // test, not an equality test: "keep-alive, close" still closes, and
  // "close, keep-alive" still closes. An equality test would keep the
  // first of those alive.
  if (req.httpVersion === '1.0') return c.includes('keep-alive');
  return !c.includes('close');
}

// The request Host, trimmed. The head shim injects an empty "Host:" line
// when a HTTP/1.1 request arrives without one (llhttp rejects those
// outright, the live server answers them), so an absent Host and an
// explicitly empty one both read as "" here -- which is what the live
// server's frontendHost returns for either.
function reqHost(req) {
  return (req.headers.host || '').trim();
}

function send(req, res, status, body, ctype, opts) {
  const o = opts || {};
  const headers = {
    'Server': SERVER_TOKEN,
    'Date': httpDate(new Date()),
  };
  if (ctype) headers['Content-Type'] = ctype;
  if (status !== 304) headers['Content-Length'] = String(body.length);
  if (o.lastmod) headers['Last-Modified'] = o.lastmod;
  // A malformed request closes the connection in the live server, whatever
  // the client asked for; every other answer echoes the request's choice.
  headers['Connection'] = o.close ? 'close' : (keepAlive(req) ? 'keep-alive' : 'close');
  // A response that closes the connection ends the socket in the
  // connection loop (see handleConnection): the leftover bytes behind it
  // -- an unread chunked body, a pipelined head -- are discarded with
  // the socket, the way the live server never parses anything after a
  // closing response (R17). A keep-alive response leaves the loop
  // running, so the leftover IS parsed as the next head and answered 400
  // for it (verified live: keep-alive chunked POST gets 405 then 400).
  if (o.etag) headers['ETag'] = o.etag;
  if (o.rangeable) headers['Accept-Ranges'] = 'bytes';
  if (o.cc) headers['Cache-Control'] = o.cc;
  if (o.xcto) headers['X-Content-Type-Options'] = 'nosniff';
  if (o.xfo) headers['X-Frame-Options'] = 'SAMEORIGIN';
  if (o.extra) Object.assign(headers, o.extra);
  res.writeHead(status, REASONS[status] || 'Error', headers);
  if (o.includeBody !== false && body.length > 0) res.end(body);
  else res.end();
}

function notModified(req, res, lastmod, etag) {
  // 304 has no body and no Content-Length: that is what the live server
  // sends, and what nginx sends.
  send(req, res, 304, Buffer.alloc(0), '', { lastmod, etag, includeBody: false });
}

function fail(req, res, code) {
  const field = code === 400 ? 'badrequest' : 'notfound';
  send(req, res, code, errBody(field), 'text/html', {});
}

// The malformed-request answer: the nginx 400 page with the connection
// closed, the way the live server answers a request its parser rejects.
// failClosed is also the answer for the routing-level 400s and the 414:
// the live server writes those with keep=false, never with the request's
// keep-alive choice, so they must not go through fail() (which echoes it).
function failClosed(req, res, code) {
  const field = code === 400 ? 'badrequest' : (code === 414 ? 'uritoolarge' : 'notfound');
  send(req, res, code, errBody(field), 'text/html', { close: true });
}

function notAllowed(req, res) {
  send(req, res, 405, errBody('notallowed'), 'text/html', {
    extra: { 'Allow': 'GET, HEAD' },
  });
}

function redirect(res, req, location) {
  const host = reqHost(req);
  if (!host) {
    // The live server's redirectIndex writes this 400 with the caller's
    // keep value, not forced close: a request without a Host but with
    // keep-alive stays open. Only the sitemap's no-Host 400 is forced
    // close (see serveSitemap).
    fail(req, res, 400);
    return;
  }
  send(req, res, 301, errBody('moved'), 'text/html', {
    extra: { 'Location': 'http://' + host + location },
  });
}

function serveResource(req, res, resource, includeBody) {
  if (!resource) {
    fail(req, res, 404);
    return;
  }
  const body = bodyOf(resource);
  const etag = resource.etag || '';
  const lastmod = resource.mod || '';
  const inm = req.headers['if-none-match'];
  if (inm && etagMatch(inm, etag)) {
    notModified(req, res, lastmod, etag);
    return;
  }
  if (!inm && lastmod) {
    const ims = req.headers['if-modified-since'];
    if (ims) {
      const dt = Date.parse(ims);
      const lm = Date.parse(lastmod);
      if (!Number.isNaN(dt) && !Number.isNaN(lm) && dt >= lm) {
        notModified(req, res, lastmod, etag);
        return;
      }
    }
  }
  const range = parseRange(req.headers.range, body.length);
  if (range.present && !range.satisfiable) {
    send(req, res, 416, errBody('notsatisfiable'), 'text/html', {
      includeBody,
      extra: { 'Content-Range': 'bytes */' + body.length },
    });
    return;
  }
  if (range.present) {
    const chunk = body.subarray(range.start, range.end + 1);
    send(req, res, 206, chunk, resource.type, {
      includeBody,
      etag,
      lastmod,
      rangeable: true,
      cc: resource.cc || '',
      xcto: !!resource.nosniff,
      xfo: !!resource.frame,
      extra: {
        'Content-Range': 'bytes ' + range.start + '-' + range.end + '/' + body.length,
      },
    });
    return;
  }
  send(req, res, 200, body, resource.type, {
    includeBody, etag, lastmod, rangeable: true,
    cc: resource.cc || '', xcto: !!resource.nosniff, xfo: !!resource.frame,
  });
}

function serveRobots(req, res) {
  const lines = ['User-agent: *'];
  for (const p of SITE.robots || []) lines.push('Disallow: ' + p);
  lines.push('Allow: /');
  const host = reqHost(req);
  if (host) lines.push('Sitemap: https://' + host + '/sitemap.xml');
  send(req, res, 200, Buffer.from(lines.join('\r\n') + '\r\n', 'utf-8'), 'text/plain', {
    rangeable: true,
  });
}

function serveSitemap(req, res) {
  const host = reqHost(req);
  if (!host) {
    failClosed(req, res, 400);
    return;
  }
  const parts = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
  ];
  for (const e of SITE.sitemap || []) {
    parts.push('<url><loc>https://' + host + e.loc + '</loc>' +
      '<lastmod>' + e.lastmod + '</lastmod>' +
      '<changefreq>' + e.freq + '</changefreq></url>');
  }
  parts.push('</urlset>');
  // The sitemap's Last-Modified is the site's last change at bake time,
  // carried in the blob -- not the landing page's cached mtime, which can
  // sit a day earlier than the sitemap's own header.
  send(req, res, 200, Buffer.from(parts.join(''), 'utf-8'), 'application/xml', {
    lastmod: SITE.sitemapmod || '',
    rangeable: true,
  });
}

function handleRequest(req, res) {
  // Requests served on this connection: the hundredth answer closes it,
  // the way nginx's keepalive_requests=100 does (see keepAlive).
  req.socket._served = (req.socket._served || 0) + 1;
  // The live server answers 400 for a target with an invalid percent
  // escape and for a duplicate Host or Content-Length, before routing
  // and before the method check.
  if (!validPercent(req.url) || hasDuplicateHostOrLength(req)) {
    failClosed(req, res, 400);
    return;
  }
  const includeBody = req.method !== 'HEAD';
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    notAllowed(req, res);
    return;
  }
  // The raw target, split at the query, with no decoding: the live server
  // routes on the path as sent, so "/%6aournal" is a 404, not the journal
  // page, and "//journal", "/./journal" and "/journal/../about" are 404s,
  // not the pages new URL() normalises them into. (decodeURIComponent
  // and new URL() used to sit here; both decode or normalise, which is
  // exactly the divergence.)
  const rawTarget = req.url || '';
  const path = rawTarget.split('?')[0];
  // Absolute-form targets are not paths on this site, and neither are
  // backslashes or NUL bytes: the live server answers 400, with the
  // connection closed. A path over 4096 bytes is a 414, also closed --
  // after the method check above, so a POST with a long path is still a
  // 405.
  if (path.includes('://') || path.includes('\\') || path.includes('\0')) {
    failClosed(req, res, 400);
    return;
  }
  if (path.length > 4096) {
    failClosed(req, res, 414);
    return;
  }
  if (path === '/' || path === '/home') {
    serveResource(req, res, RESOURCES.get('/'), includeBody);
    return;
  }
  if (path === '/index.html') {
    redirect(res, req, '/');
    return;
  }
  if (path === '/home/') {
    redirect(res, req, '/home');
    return;
  }
  if (path.endsWith('/index.html')) {
    redirect(res, req, path.slice(0, -'index.html'.length));
    return;
  }
  if (path === '/robots.txt') {
    serveRobots(req, res);
    return;
  }
  if (path === '/sitemap.xml') {
    serveSitemap(req, res);
    return;
  }
  const resource = RESOURCES.get(path);
  if (!resource) {
    fail(req, res, 404);
    return;
  }
  serveResource(req, res, resource, includeBody);
}

// ---------------------------------------------------------------------------
// The server owns every head on the connection (shim-owns-all-heads).
//
// The previous shape let Node's own parser (llhttp) decide every head
// after the first: the shim only classified the first head and handed the
// rest back with unshift. llhttp and the live core's hand-rolled parser
// disagree on the inputs that matter after the first head, and the shim
// could not see them:
// - an unread Content-Length body left on a keep-alive connection is the
//   next head, and its first byte decides the answer: live peeks one byte
//   (readRequestHead's Peek(1)) and answers 400 at once for anything
//   outside A-Z, where llhttp either answered a wrong 405 (a digit first
//   byte, R20) or waited out the head timer in silence (a lowercase or
//   '{' first byte, R18-Node);
// - a stalled second head past 15 seconds was still answered (W-new17),
//   because Node's headersTimeout is not an absolute head deadline and the
//   shim owned no timer past the first head;
// - llhttp rejects a non-numeric or comma Content-Length before the
//   handler runs (HPE_INVALID_CONTENT_LENGTH), where live never parses
//   the value at all and answers on the method gate (W-new21: 405).
// So the shim no longer hands anything to llhttp: every head is read off
// the raw socket here, classified against the live server's parse rules
// the way the Python template's _peek_head does (bad / toolarge / blank /
// dispatch), and answered by handleRequest through a small req/res facade.
// There is no http.Server, no clientError and no 'connect' event any more:
// CONNECT is just a method, and the method gate answers its 405; Expect:
// 100-continue is just a header, and no 100 is ever sent (R16).
// ---------------------------------------------------------------------------

const MAX_HEAD_BYTES = 16384;
const MAX_HEADER_LINES = 100;

// SplitN(" ", 3): the live server splits the request line on the first two
// spaces only, so "GET  / HTTP/1.1" has an empty target and a version of
// "/ HTTP/1.1", not the three clean fields a full split would give.
function splitRequestLine(line) {
  const i1 = line.indexOf(' ');
  if (i1 < 0) return null;
  const i2 = line.indexOf(' ', i1 + 1);
  if (i2 < 0) return null;
  return [line.slice(0, i1), line.slice(i1 + 1, i2), line.slice(i2 + 1)];
}

// Index just past the head terminator, or -1. CRLF and bare-LF both count:
// the live server accepts LF-only heads.
function headEnd(buf) {
  const crlf = buf.indexOf('\r\n\r\n');
  const lf = buf.indexOf('\n\n');
  let end = -1;
  if (crlf >= 0) end = crlf + 4;
  if (lf >= 0 && (end < 0 || lf + 2 < end)) end = lf + 2;
  return end;
}

// One writer for the nginx error page, shared by the head classifier
// (which answers a rejected head before dispatch) and the connection loop.
function nginxErrorHead(status, bodyLength) {
  return [
    'HTTP/1.1 ' + status + ' ' + (REASONS[status] || 'Error'),
    'Server: ' + SERVER_TOKEN,
    'Date: ' + httpDate(new Date()),
    'Content-Type: text/html',
    'Content-Length: ' + bodyLength,
    'Connection: close',
    '',
    '',
  ].join('\r\n');
}

function writeNginxError(socket, status) {
  const field = status === 431 ? 'headertoolarge' : 'badrequest';
  const body = errBody(field);
  if (socket.writable) socket.end(Buffer.concat([Buffer.from(nginxErrorHead(status, body.length), 'ascii'), body]));
  else socket.destroy();
}

function isBlankHead(head) {
  // True when the head is nothing but blank lines: the live server waits
  // for more instead of answering, and a request after blank lines is a
  // 400 there. The head includes its terminator, so a split always ends
  // on an empty last line.
  return head.toString('latin1').split('\n')
    .every((line) => line === '' || line === '\r');
}

// Parse one complete head against the live server's parse rules.
// Returns { bad: true } when the live server answers 400 -- a request line
// that is not exactly three parts, a method whose first byte is not A-Z,
// a version that does not start with "HTTP/1.", a header line with no
// colon (or an empty name before the colon), a duplicate Host or
// Content-Length, an invalid percent escape, more than 100 header lines --
// and otherwise the parsed request: the method, the target and the version
// exactly as sent, and the headers with names trimmed and lowercased and
// duplicate values merged with ", ", the way the live server merges them.
// The Content-Length VALUE is deliberately never validated: live never
// parses it (the method gate answers first), so "abc" and "5, 5" reach the
// handler and come back 405 (W-new21). A Transfer-Encoding header is
// likewise just a header here: live ignores TE entirely, and there is no
// llhttp left to refuse a CL+TE combination (W-new18).
// A head the live server accepts but a strict parser would not -- a version
// other than 1.0/1.1, a target starting with "//", an empty target, a name
// with whitespace before the colon, a non-token name, a duplicate header --
// is dispatched as-is: the handler only ever reads Connection, Host, Range
// and the conditional headers, all plain tokens, so the raw spelling of the
// rest cannot change the answer.
function parseHead(head) {
  const text = head.toString('latin1');
  const lines = text.replace(/\r\n/g, '\n').split('\n');
  const parts = splitRequestLine(lines[0] || '');
  if (!parts) return { bad: true };
  const [method, target, version] = parts;
  if (!method || method.charCodeAt(0) < 65 || method.charCodeAt(0) > 90) return { bad: true };
  if (!version.startsWith('HTTP/1.')) return { bad: true };
  if (!validPercent(target)) return { bad: true };
  const headers = Object.create(null);
  const rawHeaders = [];
  const seen = new Set();
  let headerCount = 0;
  for (const line of lines.slice(1)) {
    if (!line) continue;
    const idx = line.indexOf(':');
    if (idx <= 0) return { bad: true };
    const name = line.slice(0, idx).trim().toLowerCase();
    const value = line.slice(idx + 1).trim();
    if (name === 'host' || name === 'content-length') {
      if (seen.has(name)) return { bad: true };
      seen.add(name);
    }
    if (Object.prototype.hasOwnProperty.call(headers, name)) {
      headers[name] = headers[name] + ', ' + value;
    } else {
      headers[name] = value;
    }
    rawHeaders.push(line.slice(0, idx), value);
    headerCount++;
  }
  if (headerCount > MAX_HEADER_LINES) return { bad: true };
  return { method, target, version, headers, rawHeaders };
}

// The res half of the facade handleRequest talks to: writeHead serialises
// the status line and headers in the order given (the same order Node's
// http server wrote them), end appends the body. Nothing here adds, drops
// or reorders a header, and no chunked encoding is ever introduced: a
// response without a Content-Length (304) ends with no body, exactly as
// the live server sends it. Whether the response closes the connection is
// read off the Connection header it carries.
// A HEAD response carries no body either: the old shape got that for free
// from Node's http server, which strips the body of a HEAD response while
// keeping its Content-Length; the facade has to do it itself, or a HEAD
// 404/301/robots answer would carry the body live never sends (r13).
function makeRes(socket, isHead) {
  const res = {
    closed: false,
    writeHead(status, reason, headers) {
      const lines = ['HTTP/1.1 ' + status + ' ' + reason];
      for (const k of Object.keys(headers)) lines.push(k + ': ' + headers[k]);
      lines.push('', '');
      if (headers['Connection'] === 'close') res.closed = true;
      socket.write(Buffer.from(lines.join('\r\n'), 'ascii'));
    },
    end(body) {
      if (body && body.length && !isHead) socket.write(body);
    },
  };
  return res;
}

// One connection, owned end to end: read heads off the raw socket, classify
// each the way the Python template's _peek_head does, dispatch the ones the
// live server accepts, and never let a byte reach a second parser.
// - bad: the live server's nginx 400 page, connection closed.
// - toolarge: a head over 16 KiB, the nginx 431 page, connection closed.
// - blank: a head of nothing but blank lines is consumed and the wait
//   continues; a request after blank lines is a 400 (first head only --
//   for a later head the first-byte rule below fires on the blank line
//   itself, which is the same 400 by the shorter path).
// - dispatch: handleRequest answers it; a response that closes the
//   connection ends the socket once flushed, and whatever is buffered
//   behind it is discarded with the socket, the way the live server never
//   parses anything after a closing response (R17).
// - the R18 first-byte rule, for every head after the first: as soon as one
//   byte of the next head is buffered, a first byte outside A-Z is a 400
//   at once, with no wait for a newline. That is the unread-body case: a
//   POST answered 405 without reading its body leaves the body bytes as
//   the next head, and live answers 400 in the same instant as the 405.
//   The connection's first head is deliberately left out, as in the Python
//   template: on the live port the mux reads six bytes first and sniffs for
//   a TLS ClientHello, which it routes elsewhere instead of ever reaching
//   the peek -- this template has no mux and no TLS route, so copying
//   Peek(1) there would answer 400 to a ClientHello the live server
//   silently closes or routes. A complete first head is still classified
//   below and gets the same 400 the old way; only an incomplete first head
//   with a bad first byte still waits out the deadline instead of the live
//   instant 400 (known limitation, shared with the Python template).
// - deadlines: the live server gives a new connection 60 seconds for its
//   first bytes and 15 seconds for the rest of the head, and 15 seconds
//   for every later head -- an absolute deadline, not a per-read one. An
//   idle keep-alive connection closes after the same 15 seconds. A head
//   that never finishes is closed silently, like live.
function handleConnection(socket) {
  let buf = Buffer.alloc(0);
  let sawBlank = false;
  let done = false;
  let received = 0;
  let timer = setTimeout(() => {
    if (!done) { done = true; socket.destroy(); }
  }, 60000);
  if (timer.unref) timer.unref();
  function arm(ms) {
    clearTimeout(timer);
    timer = setTimeout(() => {
      if (!done) { done = true; socket.destroy(); }
    }, ms);
    if (timer.unref) timer.unref();
  }
  function cleanup() {
    if (done) return;
    done = true;
    clearTimeout(timer);
    socket.removeListener('data', onData);
    socket.removeListener('error', onError);
    socket.removeListener('close', onClose);
  }
  function onError() { cleanup(); }
  function onClose() { cleanup(); }
  function answerError(status) {
    cleanup();
    writeNginxError(socket, status);
  }
  function onData(chunk) {
    if (done) return;
    const before = received;
    received += chunk.length;
    if (before < 6 && received >= 6) arm(15000);
    buf = Buffer.concat([buf, chunk]);
    pump();
  }
  function pump() {
    for (;;) {
      if (done) return;
      // R18: a later head's first byte, as soon as one is buffered.
      if ((socket._served || 0) >= 1 && buf.length >= 1) {
        const b0 = buf[0];
        if (b0 < 65 || b0 > 90) {
          answerError(400);
          return;
        }
      }
      const end = headEnd(buf);
      if (end < 0) {
        // No complete head yet. A buffer of nothing but blank lines is a
        // client that sent only empty lines: wait for more instead of
        // classifying it. (For a later head the first-byte rule above has
        // already fired on the blank line itself.)
        if (buf.length === 0) {
          // Nothing buffered: an idle keep-alive connection waits under
          // the 15-second head deadline; a fresh connection keeps the
          // 60-second first-byte window armed at connect.
          if ((socket._served || 0) >= 1) arm(15000);
          return;
        }
        if (/^(?:\r\n|\n)*$/.test(buf.toString('latin1'))) return;
        // If the buffered bytes already exceed the live server's head
        // limit, the head is too large whatever follows: answer 431 now
        // instead of waiting for a terminator.
        if (buf.length > MAX_HEAD_BYTES) {
          answerError(431);
          return;
        }
        return;
      }
      const head = buf.subarray(0, end);
      buf = buf.subarray(end);
      if (isBlankHead(head)) {
        sawBlank = true;
        continue;
      }
      if (sawBlank) {
        answerError(400);
        return;
      }
      if (head.length > MAX_HEAD_BYTES) {
        answerError(431);
        return;
      }
      const parsed = parseHead(head);
      if (parsed.bad) {
        answerError(400);
        return;
      }
      // Dispatch: the handler counts the request on the socket, and the
      // response carries the connection's fate in its Connection header.
      const req = {
        method: parsed.method,
        url: parsed.target,
        httpVersion: parsed.version === 'HTTP/1.0' ? '1.0' : '1.1',
        headers: parsed.headers,
        rawHeaders: parsed.rawHeaders,
        socket,
      };
      const res = makeRes(socket, parsed.method === 'HEAD');
      try {
        handleRequest(req, res);
      } catch (e) {
        // A dispatch that throws must not take the process down with it:
        // close this connection with nothing further written. (The live
        // server never crashes on a request; a throw here is a bug in the
        // template, and it surfaces in the process log, not in the bytes.)
        process.stderr.write('retired node dispatch error: ' + (e && e.stack || e) + '\n');
        cleanup();
        socket.destroy();
        return;
      }
      if (res.closed) {
        // R17: this answer closes the connection. End the socket once the
        // response is flushed and never parse what is buffered behind it.
        cleanup();
        socket.end();
        return;
      }
      // Keep-alive: loop on whatever is already buffered (a pipelined
      // next head is classified at once); if nothing is buffered the loop
      // top arms the 15-second deadline for the next head.
    }
  }
  socket.on('data', onData);
  socket.on('error', onError);
  socket.on('close', onClose);
}

const server = net.createServer(handleConnection);

function main() {
  const argv = process.argv.slice(2);
  let port = parseInt(process.env.PORT || '8080', 10);
  let bind = '0.0.0.0';
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--port' && argv[i + 1]) port = parseInt(argv[i + 1], 10);
    if (argv[i] === '--bind' && argv[i + 1]) bind = argv[i + 1];
  }

  // Another listener may already hold this port -- wait for it to give way
  // instead of taking the socket from it.
  //
  // The check uses connect, not bind. SO_REUSEADDR lets bind succeed on a
  // port that already has a listener, so that probe answers the wrong
  // question; connect either connects or it does not.
  //
  // The wait has a limit: if the old process never exits (or the port is held
  // by an unrelated service), hanging here forever with no log and no exit
  // says nothing. After 30 seconds, fail loudly instead.
  const deadline = Date.now() + 30000;
  (function probe() {
    const sock = net.connect({ host: '127.0.0.1', port });
    sock.setTimeout(1000);
    sock.on('connect', () => {
      sock.destroy();
      if (Date.now() >= deadline) {
        process.stderr.write('port ' + port + ' still in use after 30s, giving up\n');
        process.exit(1);
      }
      setTimeout(probe, 2000);
    });
    sock.on('error', () => {
      sock.destroy();
      // The connection loop above owns each socket end to end (see
      // handleConnection).
      server.listen(port, bind, () => {
        process.stdout.write(
          'Serving on http://' + bind + ':' + port + ' (pid ' + process.pid + ')\n');
      });
    });
    sock.on('timeout', () => sock.destroy());
  })();
}

main();
`

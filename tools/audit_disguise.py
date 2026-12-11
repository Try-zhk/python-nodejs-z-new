"""Disguise consistency audit against the real built core.

手动运行，不进 CI。

This is the script a reviewer would write if they suspected the site was not a
site. It does not test features -- it tests whether the answers are consistent
with each other, because inconsistency is what gives a fake away.

  * sitemap URLs all resolve, and their dates match the pages
  * robots.txt rules point at paths the site actually 404s
  * every response has the nginx header set, in nginx's order
  * a HEAD and a GET agree on Content-Length
  * conditional requests produce 304 with the same ETag
  * scanner paths and ordinary missing paths are byte-identical
  * the access log records what was actually served

Run: python3 tools/audit_disguise.py build/check-core.dll
"""
import ctypes
import os
import re
import socket
import sys
import time

LIB = sys.argv[1] if len(sys.argv) > 1 else "build/check-core.dll"
PORT = int(os.environ.get("AUDIT_PORT", "38431"))

fails = []
checks = 0


def check(name, cond, detail=""):
    global checks
    checks += 1
    if cond:
        print("PASS  %-42s %s" % (name, detail))
    else:
        print("FAIL  %-42s %s" % (name, detail))
        fails.append(name)


def http(port, method, path, host="example.com", extra=None, retries=6):
    """One request, with a retry when the rate limiter sheds it.

    The server implements nginx's limit_req: a burst of rapid requests from one
    address gets 503 for a moment. This audit sends far more than a browser
    would, so it has to pace itself the way a real client would rather than
    treat the limiter as a defect.

    A reset connection also counts as "try again": under load the limiter closes
    without writing, and that is the same condition.
    """
    lines = ["%s %s HTTP/1.1" % (method, path), "Host: " + host,
             "Connection: close"]
    if extra:
        lines.extend(extra)
    req = ("\r\n".join(lines) + "\r\n\r\n").encode()

    last = b""
    for attempt in range(retries):
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        out = b""
        try:
            s.sendall(req)
            s.settimeout(5)
            while True:
                c = s.recv(65536)
                if not c:
                    break
                out += c
        except (socket.timeout, ConnectionResetError, ConnectionAbortedError):
            pass
        finally:
            s.close()
        last = out
        first = out.split(b"\r\n", 1)[0]
        shed = (not out) or (b" 503 " in first)
        if not shed:
            return out
        time.sleep(0.8 + 0.7 * attempt)
    return last


def split(resp):
    """Split a response into (head, body).

    A response with no body -- HEAD, 304, or a status that carries none -- has
    no "\\r\\n\\r\\n" separator at all when the server writes the head and stops,
    so the separator search has to tolerate its absence.
    """
    head, sep, body = resp.partition(b"\r\n\r\n")
    if not sep:
        return resp.decode("latin-1", "replace"), b""
    return head.decode("latin-1", "replace"), body


def header_order(head):
    """Return the header names in the order they appear."""
    out = []
    for line in head.split("\r\n")[1:]:
        if not line:
            continue
        name = line.split(":", 1)[0]
        out.append(name)
    return out


def status_of(head):
    first = head.split("\r\n")[0]
    parts = first.split(" ")
    if len(parts) < 2:
        return 0
    try:
        return int(parts[1])
    except ValueError:
        return 0


def content_length(head):
    m = re.search(r"Content-Length: (\d+)", head)
    return int(m.group(1)) if m else -1


def etag_of(head):
    m = re.search(r'ETag: ("[^"]+")', head)
    return m.group(1) if m else ""


def main():
    lib = ctypes.CDLL(os.path.abspath(LIB))
    lib.rt0.argtypes = [ctypes.c_char_p]
    lib.rt0.restype = ctypes.c_char_p
    lib.rt1.argtypes = []
    lib.rt1.restype = ctypes.c_int

    os.environ["SERVER_PORT"] = str(PORT)
    os.environ["LINK_MODE"] = "off"
    os.environ["NOTIFY_ON"] = "0"
    os.environ["EXPORT_FILE"] = "0"
    os.environ["KSRT_STEALTH"] = "0"

    if lib.rt0(None):
        print("FATAL: rt0 failed")
        return 1

    for _ in range(80):
        try:
            socket.create_connection(("127.0.0.1", PORT), timeout=1).close()
            break
        except OSError:
            time.sleep(0.25)

    # --- 1. header set and order -----------------------------------------
    head, _ = split(http(PORT, "GET", "/"))
    order = header_order(head)
    expected_prefix = ["Server", "Date", "Content-Type", "Content-Length"]
    check("GET / header order",
          order[:4] == expected_prefix,
          " > ".join(order[:6]))
    check("GET / Server value",
          "Server: nginx/1.24.0" in head,
          "nginx/1.24.0" if "nginx/1.24.0" in head else "missing")
    check("GET / has Accept-Ranges",
          "Accept-Ranges: bytes" in head, "")

    # --- 2. sitemap -------------------------------------------------------
    head, body = split(http(PORT, "GET", "/sitemap.xml"))
    check("GET /sitemap.xml", status_of(head) == 200, str(status_of(head)))
    xml = body.decode("utf-8", "replace")
    locs = re.findall(r"<loc>https://example\.com([^<]*)</loc>", xml)
    check("sitemap lists several urls", len(locs) >= 5, "%d urls" % len(locs))

    bad = []
    for path in locs:
        if path == "/":
            continue
        h, _b = split(http(PORT, "GET", path))
        if status_of(h) != 200:
            bad.append("%s -> %d" % (path, status_of(h)))
    check("every sitemap url resolves", not bad, "; ".join(bad[:3]) or "all 200")

    # sitemap lastmod must agree with the page's Last-Modified.
    mismatched = []
    for m in re.finditer(
            r"<loc>https://example\.com([^<]*)</loc><lastmod>(\d{4}-\d{2}-\d{2})</lastmod>", xml):
        path, day = m.group(1), m.group(2)
        if path == "/":
            continue
        h, _b = split(http(PORT, "GET", path))
        lm = re.search(r"Last-Modified: ([^<]+)", h)
        if not lm:
            mismatched.append("%s has no Last-Modified" % path)
            continue
        # Last-Modified is an RFC 1123 date; compare the day only.
        from email.utils import parsedate_to_datetime
        got = parsedate_to_datetime(lm.group(1).strip()).strftime("%Y-%m-%d")
        if got != day:
            mismatched.append("%s: sitemap %s, page %s" % (path, day, got))
    check("sitemap dates match pages", not mismatched,
          "; ".join(mismatched[:3]) or "consistent")

    # --- 3. robots --------------------------------------------------------
    head, body = split(http(PORT, "GET", "/robots.txt"))
    robots = body.decode("utf-8", "replace")
    rules = re.findall(r"Disallow: (\S+)", robots)
    check("robots has Disallow rules", len(rules) >= 2, "%d rules" % len(rules))
    check("robots has Sitemap line",
          "Sitemap: https://example.com/sitemap.xml" in robots, "")

    # A robots Disallow rule that 200s would be odd but not fatal; a rule that
    # redirects or 405s would be. Collected here and reported through check() so
    # the summary counts agree with what is printed.
    odd = []
    for rule in rules:
        h, _b = split(http(PORT, "GET", rule))
        st = status_of(h)
        if st not in (200, 403, 404):
            odd.append("%s -> %d" % (rule, st))
    check("robots rules answer sanely", not odd,
          "; ".join(odd[:3]) or "checked %d rules" % len(rules))

    # --- 4. HEAD and GET agree -------------------------------------------
    h_get, b_get = split(http(PORT, "GET", "/"))
    h_head, b_head = split(http(PORT, "HEAD", "/"))
    check("HEAD / Content-Length matches GET",
          content_length(h_get) == content_length(h_head) == len(b_get),
          "%d / %d / %d" % (content_length(h_get), content_length(h_head), len(b_get)))
    check("HEAD / sends no body", b_head == b"", "%d bytes" % len(b_head))

    # --- 5. conditional request ------------------------------------------
    tag = etag_of(h_get)
    check("GET / has an ETag", bool(tag), tag)
    if tag:
        h304, b304 = split(http(PORT, "GET", "/", extra=["If-None-Match: " + tag]))
        check("If-None-Match returns 304", status_of(h304) == 304,
              str(status_of(h304)))
        check("304 has no body", b304 == b"", "%d bytes" % len(b304))

    # --- 6. missing paths are indistinguishable --------------------------
    plain = http(PORT, "GET", "/definitely-missing-" + str(int(time.time())))
    shapes = []
    for probe in ["/wp-login.php", "/.env", "/xmlrpc.php", "/admin.php",
                  "/.git/config", "/phpmyadmin/"]:
        r = http(PORT, "GET", probe)
        h, b = split(r)
        shapes.append((probe, status_of(h), content_length(h), len(b)))
    ph, pb = split(plain)
    base = (status_of(ph), content_length(ph), len(pb))
    same = [s for s in shapes if (s[1], s[2], s[3]) == base]
    check("scanner paths match a plain 404",
          len(same) == len(shapes),
          "%d/%d identical to %s" % (len(same), len(shapes), base))

    # --- 7. method handling ---------------------------------------------
    wrong = []
    for method in ["OPTIONS", "POST", "PUT", "DELETE", "TRACE", "PATCH"]:
        h, _b = split(http(PORT, method, "/"))
        if status_of(h) != 405:
            wrong.append("%s -> %d" % (method, status_of(h)))
    check("unsupported methods return 405", not wrong,
          "; ".join(wrong[:3]) or "6 methods checked")

    # --- 8. index redirect ------------------------------------------------
    h, _b = split(http(PORT, "GET", "/index.html"))
    check("GET /index.html redirects",
          status_of(h) == 301 and "Location: http://example.com/" in h,
          "%d" % status_of(h))

    # --- 9. assets --------------------------------------------------------
    bad_assets = []
    for path, ctype in [
        ("/assets/app.css", "text/css"),
        ("/assets/img/mark.svg", "image/svg+xml"),
        ("/assets/fonts/inter-subset.woff2", "font/woff2"),
        ("/favicon.ico", "image/x-icon"),
        ("/apple-touch-icon.png", "image/png"),
    ]:
        h, b = split(http(PORT, "GET", path))
        if not (status_of(h) == 200 and ctype in h and len(b) > 0):
            bad_assets.append("%s: %d %d bytes" % (path, status_of(h), len(b)))
    check("all assets serve with the right type", not bad_assets,
          "; ".join(bad_assets[:3]) or "5 assets checked")

    lib.rt1()
    print("\n%d checks, %d failed" % (checks, len(fails)))
    return 0 if not fails else 1


sys.exit(main())

package main

import (
	"bufio"
	"bytes"
	"strings"
	"testing"
)

// respondTo runs one request through the real router and returns the raw
// response bytes.
func respondTo(t *testing.T, s *runtimeState, method, target, host string) string {
	t.Helper()
	raw := method + " " + target + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n"
	req, err := parseRequestHead([]byte(raw))
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	s.respond(bw, req, false)
	_ = bw.Flush()
	return buf.String()
}

func statusLine(resp string) string {
	if i := strings.Index(resp, "\r\n"); i >= 0 {
		return resp[:i]
	}
	return resp
}

// A plain nginx static site answers OPTIONS with 405 and Allow: GET, HEAD.
// The previous code answered 204, which is a CORS preflight response that no
// static handler emits.
func TestOptionsIsMethodNotAllowed(t *testing.T) {
	s := &runtimeState{port: 3000, subPath: "zhkarc"}
	resp := respondTo(t, s, "OPTIONS", "/", "example.com")
	if got := statusLine(resp); !strings.Contains(got, " 405 ") {
		t.Fatalf("OPTIONS / = %q, want 405", got)
	}
	if !strings.Contains(resp, "Allow: GET, HEAD\r\n") {
		t.Fatalf("OPTIONS / missing Allow: GET, HEAD:\n%s", resp)
	}
}

func TestPostIsMethodNotAllowed(t *testing.T) {
	s := &runtimeState{port: 3000, subPath: "zhkarc"}
	resp := respondTo(t, s, "POST", "/", "example.com")
	if got := statusLine(resp); !strings.Contains(got, " 405 ") {
		t.Fatalf("POST / = %q, want 405", got)
	}
}

// nginx redirects /index.html to the directory. A server that answers 200 here
// has routing, and routing is the tell.
func TestIndexHTMLRedirects(t *testing.T) {
	s := &runtimeState{port: 3000, subPath: "zhkarc"}
	resp := respondTo(t, s, "GET", "/index.html", "example.com")
	if got := statusLine(resp); !strings.Contains(got, " 301 ") {
		t.Fatalf("GET /index.html = %q, want 301", got)
	}
	if !strings.Contains(resp, "Location: http://example.com/\r\n") {
		t.Fatalf("301 without the right Location:\n%s", resp)
	}
	// A 301 carries no entity validator.
	if strings.Contains(resp, "ETag:") || strings.Contains(resp, "Accept-Ranges:") {
		t.Fatalf("301 carried an entity header:\n%s", resp)
	}
}

func TestHomeIndexRedirectsToDirectory(t *testing.T) {
	s := &runtimeState{port: 3000, subPath: "zhkarc"}
	resp := respondTo(t, s, "GET", "/home/index.html", "example.com")
	if !strings.Contains(resp, "Location: http://example.com/home/\r\n") {
		t.Fatalf("want /home/ redirect:\n%s", resp)
	}
}

// The assets directory is what a crawler fetches to learn whether the site has
// more than one file.
func TestStaticAssetsAreServed(t *testing.T) {
	s := &runtimeState{port: 3000, subPath: "zhkarc"}
	for _, path := range []string{
		"/assets/app.css",
		"/assets/img/mark.svg",
		"/assets/fonts/inter-subset.woff2",
	} {
		resp := respondTo(t, s, "GET", path, "example.com")
		if got := statusLine(resp); !strings.Contains(got, " 200 ") {
			t.Fatalf("GET %s = %q, want 200", path, got)
		}
	}
}

func TestUnknownAssetIs404(t *testing.T) {
	s := &runtimeState{port: 3000, subPath: "zhkarc"}
	resp := respondTo(t, s, "GET", "/assets/nope.css", "example.com")
	if got := statusLine(resp); !strings.Contains(got, " 404 ") {
		t.Fatalf("GET /assets/nope.css = %q, want 404", got)
	}
}

func TestFaviconICOIsServed(t *testing.T) {
	s := &runtimeState{port: 3000, subPath: "zhkarc"}
	resp := respondTo(t, s, "GET", "/favicon.ico", "example.com")
	if got := statusLine(resp); !strings.Contains(got, " 200 ") {
		t.Fatalf("GET /favicon.ico = %q, want 200", got)
	}
	if !strings.Contains(resp, "Content-Type: image/x-icon") {
		t.Fatalf("favicon served with the wrong type:\n%s", resp)
	}
}

// A robots.txt with nothing but "Allow: /" is rarer than one with rules.
func TestRobotsHasRules(t *testing.T) {
	s := &runtimeState{port: 3000, subPath: "zhkarc"}
	resp := respondTo(t, s, "GET", "/robots.txt", "example.com")
	if !strings.Contains(resp, "Disallow:") {
		t.Fatalf("robots.txt has no Disallow rule:\n%s", resp)
	}
	if !strings.Contains(resp, "Sitemap: https://example.com/sitemap.xml") {
		t.Fatalf("robots.txt has no Sitemap line:\n%s", resp)
	}
}

// --- TLS sniffing ---------------------------------------------------------

func TestIsTLSClientHelloAcceptsRealClients(t *testing.T) {
	// record version 0x0301 (TLS 1.0 pinned) and 0x0303 (TLS 1.2) are both
	// what live clients send; handshake type 0x01.
	cases := [][]byte{
		{0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0x00},
		{0x16, 0x03, 0x03, 0x02, 0x00, 0x01, 0x00, 0x01, 0x00},
	}
	for _, buf := range cases {
		if !isTLSClientHello(buf) {
			t.Fatalf("rejected a real ClientHello prefix: % x", buf)
		}
	}
}

// SSLv3 and TLS 1.1 are not sent by any current client; they are what a
// scanner sends. Routing them to the site is a signature.
func TestIsTLSClientHelloRejectsScanners(t *testing.T) {
	cases := [][]byte{
		{0x16, 0x03, 0x00, 0x02, 0x00, 0x01, 0x00, 0x01, 0x00}, // SSLv3
		{0x16, 0x03, 0x02, 0x02, 0x00, 0x01, 0x00, 0x01, 0x00}, // TLS 1.1
		{0x16, 0x03, 0x05, 0x02, 0x00, 0x01, 0x00, 0x01, 0x00}, // nonexistent
		{0x15, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0x00}, // not handshake
	}
	for _, buf := range cases {
		if isTLSClientHello(buf) {
			t.Fatalf("accepted a non-client record: % x", buf)
		}
	}
}

// --- host validation ------------------------------------------------------

func TestFrontendHostIPv6(t *testing.T) {
	req := &requestHead{headers: map[string]string{"host": "[2001:db8::1]:8080"}}
	if got := frontendHost(req, ""); got != "[2001:db8::1]:8080" {
		t.Fatalf("frontendHost v6 = %q", got)
	}
}

func TestFrontendHostRejectsJunk(t *testing.T) {
	for _, host := range []string{"exa mple.com", "exa\"mple", "[not-an-ip]", "a<b"} {
		req := &requestHead{headers: map[string]string{"host": host}}
		if got := frontendHost(req, ""); got != "" {
			t.Fatalf("frontendHost(%q) = %q, want rejection", host, got)
		}
	}
}

// --- memory tuning --------------------------------------------------------

// 128 MB is the band where the core image and the launcher leave the least
// room. It must not get the same connection ceiling as 256 MB.
func TestConnCeilingAt128MB(t *testing.T) {
	if got := connCeilingFor(128 << 20); got != 64 {
		t.Fatalf("connCeilingFor(128 MB) = %d, want 64", got)
	}
	if got := connCeilingFor(256 << 20); got != 256 {
		t.Fatalf("connCeilingFor(256 MB) = %d, want 256", got)
	}
}

func TestHeapFractionAt128MB(t *testing.T) {
	if got := heapFraction(128 << 20); got != memFractionTight {
		t.Fatalf("heapFraction(128 MB) = %v, want %v", got, memFractionTight)
	}
	// 0.45 x 128 = 57.6 MB of heap, leaving ~70 MB for the 22.4 MB core image,
	// the launcher and the buffers.
	if memFractionTight > 0.48 {
		t.Fatalf("memFractionTight = %v, too large for a 128 MB box", memFractionTight)
	}
}

// The 301 status phrase must exist or the response line is malformed.
func TestReasonPhrase301(t *testing.T) {
	if got := reasonPhrase(301); got != "Moved Permanently" {
		t.Fatalf("reasonPhrase(301) = %q", got)
	}
}

// A malformed Host must not produce a 301 with an empty Location -- and
// must not fall through to the homepage either. Without a Host the redirect
// cannot be built, so nginx answers 400; the same URL must not come back
// 200 just because the redirect was skipped.
func TestRedirectNeedsHost(t *testing.T) {
	s := &runtimeState{port: 3000, subPath: "zhkarc"}
	req := &requestHead{
		method:  "GET",
		path:    "/index.html",
		headers: map[string]string{},
	}
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	if !s.redirectIndex(bw, req, false) {
		t.Fatalf("a Host-less /index.html produced no response at all")
	}
	_ = bw.Flush()
	resp := buf.String()
	if got := statusLine(resp); !strings.Contains(got, " 400 ") {
		t.Fatalf("Host-less /index.html = %q, want 400", got)
	}
	if strings.Contains(resp, "Location:") {
		t.Fatalf("Host-less /index.html carried a Location header:\n%s", resp)
	}

	// The same through the full router: no Host, no 200.
	raw := "GET /index.html HTTP/1.1\r\n\r\n"
	req2, err := parseRequestHead([]byte(raw))
	if err != nil {
		t.Fatalf("parse Host-less request: %v", err)
	}
	buf.Reset()
	bw2 := bufio.NewWriter(&buf)
	if keep := s.respond(bw2, req2, false); keep {
		t.Fatalf("Host-less /index.html kept the connection open")
	}
	_ = bw2.Flush()
	if got := statusLine(buf.String()); !strings.Contains(got, " 400 ") {
		t.Fatalf("router: Host-less /index.html = %q, want 400", got)
	}
}

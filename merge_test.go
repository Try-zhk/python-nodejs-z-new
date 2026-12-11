// Tests for the old-files merge items: M1 (Range/IMS), M2 (per-IP gate),
// M4 (subscription 503), M9 (certificate degrade), M10 (loopback health),
// M3 verification (T7 ii, live HTTP late-tunnel check), NEW-4 (rt2 diag).
package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// respondToHeaders runs one request with extra headers through the router.
func respondToHeaders(t *testing.T, s *runtimeState, method, target, host string, headers map[string]string) string {
	t.Helper()
	var sb strings.Builder
	sb.WriteString(method + " " + target + " HTTP/1.1\r\nHost: " + host + "\r\n")
	for k, v := range headers {
		sb.WriteString(k + ": " + v + "\r\n")
	}
	sb.WriteString("\r\n")
	req, err := parseRequestHead([]byte(sb.String()))
	if err != nil {
		t.Fatalf("parse %q: %v", sb.String(), err)
	}
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	s.respond(bw, req, false)
	_ = bw.Flush()
	return buf.String()
}

// respondToAs is respondTo with a peer address attached (as serveFrontend
// does from the accepted socket).
func respondToAs(t *testing.T, s *runtimeState, method, target, host, remote string) string {
	t.Helper()
	raw := method + " " + target + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n"
	req, err := parseRequestHead([]byte(raw))
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	req.remote = remote
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	s.respond(bw, req, false)
	_ = bw.Flush()
	return buf.String()
}

func headerValue(resp, name string) string {
	for _, line := range strings.Split(resp, "\r\n") {
		if strings.HasPrefix(strings.ToLower(line), strings.ToLower(name)+":") {
			return strings.TrimSpace(line[len(name)+1:])
		}
	}
	return ""
}

func respBody(resp string) string {
	if i := strings.Index(resp, "\r\n\r\n"); i >= 0 {
		return resp[i+4:]
	}
	return ""
}

// ---------------------------------------------------------------------------
// M1: parseRange
// ---------------------------------------------------------------------------

func TestParseRangeMatrix(t *testing.T) {
	const size = 1000
	cases := []struct {
		header               string
		start, end           int
		satisfiable, present bool
	}{
		{"", 0, 0, false, false},
		{"bytes=0-99", 0, 99, true, true},
		{"bytes=100-", 100, 999, true, true},
		{"bytes=-500", 500, 999, true, true},
		{"bytes=-1000", 0, 999, true, true},    // suffix >= size: whole file
		{"bytes=-1001", 0, 999, true, true},    // suffix > size: whole file
		{"bytes=0-999999", 0, 999, true, true}, // end clamps
		{"bytes=999-999", 999, 999, true, true},
		{"bytes=1000-", 0, 0, false, true},       // start past the end
		{"bytes=500-499", 0, 0, false, true},     // reversed
		{"bytes=-0", 0, 0, false, true},          // empty suffix
		{"bytes=0-10,20-30", 0, 0, false, false}, // multi-range: whole file
		{"bytes=abc", 0, 0, false, false},        // malformed: ignored
		{"bytes=0-", 0, 999, true, true},
		{"items=0-99", 0, 0, false, false},                   // wrong unit
		{"bytes=0-99999999999999999999", 0, 999, true, true}, // saturates, clamps
		{"bytes=99999999999999999999-", 0, 0, false, true},   // saturates, past end
		{"Bytes=0-9", 0, 9, true, true},                      // unit case-insensitive
		{"bytes = 0-9", 0, 9, true, true},                    // spaces around =
	}
	for _, tc := range cases {
		rng, sat, pres := parseRange(tc.header, size)
		if sat != tc.satisfiable || pres != tc.present {
			t.Fatalf("parseRange(%q): satisfiable=%v present=%v, want %v %v",
				tc.header, sat, pres, tc.satisfiable, tc.present)
		}
		if tc.satisfiable && (rng.start != tc.start || rng.end != tc.end) {
			t.Fatalf("parseRange(%q): [%d,%d], want [%d,%d]",
				tc.header, rng.start, rng.end, tc.start, tc.end)
		}
	}
	// Empty body: any range is unsatisfiable.
	if _, sat, pres := parseRange("bytes=0-0", 0); !pres || sat {
		t.Fatalf("parseRange on empty body: present=%v satisfiable=%v", pres, sat)
	}
}

// ---------------------------------------------------------------------------
// M1: serveRangeable through the router (favicon.ico has a fixed body,
// a known mtime and an ETag, so every branch is observable).
// ---------------------------------------------------------------------------

func TestRangeableFavicon(t *testing.T) {
	s := &runtimeState{port: 3000, subPath: "zhkarc"}
	full := respondTo(t, s, "GET", "/favicon.ico", "example.com")
	if !strings.Contains(statusLine(full), " 200 ") {
		t.Fatalf("plain GET = %q, want 200", statusLine(full))
	}
	if got := headerValue(full, "Accept-Ranges"); got != "bytes" {
		t.Fatalf("200 without Accept-Ranges: bytes: %q", got)
	}
	n := len(faviconICO)

	// Single range.
	part := respondToHeaders(t, s, "GET", "/favicon.ico", "example.com",
		map[string]string{"Range": "bytes=0-9"})
	if !strings.Contains(statusLine(part), " 206 ") {
		t.Fatalf("Range 0-9 = %q, want 206", statusLine(part))
	}
	if got := headerValue(part, "Content-Range"); got != fmt.Sprintf("bytes 0-9/%d", n) {
		t.Fatalf("Content-Range = %q", got)
	}
	if got := headerValue(part, "Content-Length"); got != "10" {
		t.Fatalf("Content-Length = %q, want 10", got)
	}
	if got := respBody(part); got != string(faviconICO[:10]) {
		t.Fatalf("206 body is not the first 10 bytes")
	}

	// Suffix range.
	suffix := respondToHeaders(t, s, "GET", "/favicon.ico", "example.com",
		map[string]string{"Range": "bytes=-10"})
	if !strings.Contains(statusLine(suffix), " 206 ") {
		t.Fatalf("suffix Range = %q, want 206", statusLine(suffix))
	}
	if got := headerValue(suffix, "Content-Range"); got != fmt.Sprintf("bytes %d-%d/%d", n-10, n-1, n) {
		t.Fatalf("suffix Content-Range = %q", got)
	}

	// Out of range: 416 + Content-Range: bytes */N.
	past := respondToHeaders(t, s, "GET", "/favicon.ico", "example.com",
		map[string]string{"Range": fmt.Sprintf("bytes=%d-", n)})
	if !strings.Contains(statusLine(past), " 416 ") {
		t.Fatalf("past-end Range = %q, want 416", statusLine(past))
	}
	if got := headerValue(past, "Content-Range"); got != fmt.Sprintf("bytes */%d", n) {
		t.Fatalf("416 Content-Range = %q, want bytes */%d", got, n)
	}

	// Multi-range: the whole file with 200.
	multi := respondToHeaders(t, s, "GET", "/favicon.ico", "example.com",
		map[string]string{"Range": "bytes=0-9,20-29"})
	if !strings.Contains(statusLine(multi), " 200 ") {
		t.Fatalf("multi-range = %q, want 200", statusLine(multi))
	}
	if got := respBody(multi); got != string(faviconICO) {
		t.Fatalf("multi-range body is not the whole file")
	}

	// HEAD with a range: 206 headers, no body.
	head := respondToHeaders(t, s, "HEAD", "/favicon.ico", "example.com",
		map[string]string{"Range": "bytes=0-9"})
	if !strings.Contains(statusLine(head), " 206 ") {
		t.Fatalf("HEAD Range = %q, want 206", statusLine(head))
	}
	if got := respBody(head); got != "" {
		t.Fatalf("HEAD Range wrote a body")
	}
}

// If-Modified-Since: equal to Last-Modified and later both 304; earlier 200.
// A present-but-not-matching If-None-Match suppresses IMS (RFC 7232 §3.2).
func TestIfModifiedSince(t *testing.T) {
	s := &runtimeState{port: 3000, subPath: "zhkarc"}
	plain := respondTo(t, s, "GET", "/favicon.ico", "example.com")
	lm := headerValue(plain, "Last-Modified")
	if lm == "" {
		t.Fatalf("no Last-Modified on the plain 200:\n%s", plain)
	}
	etag := headerValue(plain, "ETag")
	if etag == "" {
		t.Fatalf("no ETag on the plain 200")
	}

	eq := respondToHeaders(t, s, "GET", "/favicon.ico", "example.com",
		map[string]string{"If-Modified-Since": lm})
	if !strings.Contains(statusLine(eq), " 304 ") {
		t.Fatalf("IMS == Last-Modified = %q, want 304", statusLine(eq))
	}
	if got := headerValue(eq, "Last-Modified"); got != lm {
		t.Fatalf("304 Last-Modified = %q, want %q", got, lm)
	}

	later := respondToHeaders(t, s, "GET", "/favicon.ico", "example.com",
		map[string]string{"If-Modified-Since": "Mon, 03 Nov 2031 09:14:07 GMT"})
	if !strings.Contains(statusLine(later), " 304 ") {
		t.Fatalf("IMS later than Last-Modified = %q, want 304", statusLine(later))
	}

	earlier := respondToHeaders(t, s, "GET", "/favicon.ico", "example.com",
		map[string]string{"If-Modified-Since": "Mon, 03 Nov 2025 09:14:06 GMT"})
	if !strings.Contains(statusLine(earlier), " 200 ") {
		t.Fatalf("IMS earlier than Last-Modified = %q, want 200", statusLine(earlier))
	}

	// If-None-Match present but not matching: IMS is ignored, 200.
	both := respondToHeaders(t, s, "GET", "/favicon.ico", "example.com",
		map[string]string{"If-Modified-Since": lm, "If-None-Match": `"deadbeef-1"`})
	if !strings.Contains(statusLine(both), " 200 ") {
		t.Fatalf("non-matching INM + matching IMS = %q, want 200", statusLine(both))
	}

	// Matching If-None-Match still wins over everything.
	match := respondToHeaders(t, s, "GET", "/favicon.ico", "example.com",
		map[string]string{"If-None-Match": etag})
	if !strings.Contains(statusLine(match), " 304 ") {
		t.Fatalf("matching INM = %q, want 304", statusLine(match))
	}
}

// Range also works on the home page and on /assets (the two route families
// the merge item names); robots.txt and sitemap.xml are generated per
// request and stay un-ranged.
func TestRangeablePageAndAsset(t *testing.T) {
	s := &runtimeState{port: 3000, subPath: "zhkarc"}
	page := respondToHeaders(t, s, "GET", "/", "example.com",
		map[string]string{"Range": "bytes=0-99"})
	if !strings.Contains(statusLine(page), " 206 ") {
		t.Fatalf("GET / with Range = %q, want 206", statusLine(page))
	}
	if got := headerValue(page, "Content-Length"); got != "100" {
		t.Fatalf("page 206 Content-Length = %q, want 100", got)
	}

	css := respondToHeaders(t, s, "GET", "/assets/app.css", "example.com",
		map[string]string{"Range": "bytes=-50"})
	if !strings.Contains(statusLine(css), " 206 ") {
		t.Fatalf("GET /assets/app.css suffix Range = %q, want 206", statusLine(css))
	}

	robots := respondToHeaders(t, s, "GET", "/robots.txt", "example.com",
		map[string]string{"Range": "bytes=0-9"})
	if !strings.Contains(statusLine(robots), " 200 ") {
		t.Fatalf("robots.txt with Range = %q, want 200 (generated, un-ranged)", statusLine(robots))
	}
}

// ---------------------------------------------------------------------------
// M2: clientKey
// ---------------------------------------------------------------------------

type fakeAddr struct{ s string }

func (a fakeAddr) Network() string { return "tcp" }
func (a fakeAddr) String() string  { return a.s }

type fakePeerConn struct {
	net.Conn
	addr   net.Addr
	closed bool
}

func (c *fakePeerConn) RemoteAddr() net.Addr { return c.addr }
func (c *fakePeerConn) Close() error         { c.closed = true; return nil }

func fakeConn(addr string) *fakePeerConn {
	return &fakePeerConn{addr: fakeAddr{addr}}
}

func TestClientKeyAggregation(t *testing.T) {
	cases := []struct {
		addr, want string
	}{
		{"192.0.2.1:1234", "192.0.2.1"},
		{"127.0.0.1:9", "127.0.0.1"},
		{"[::ffff:192.0.2.1]:1234", "192.0.2.1"}, // v4-mapped: reduced to v4
		{"[2001:db8:85a3::8a2e:370:7334]:1234", "2001:db8:85a3::"},
		{"[2001:db8:85a3::1:2:3]:80", "2001:db8:85a3::"}, // same /64, same key
		{"[2001:db8:85a4::1]:80", "2001:db8:85a4::"},     // different /64
		{"[::1]:1234", "::"},                             // ::1's own /64 is :: -- aggregation, not identity
	}
	for _, tc := range cases {
		if got := clientKey(fakeConn(tc.addr)); got != tc.want {
			t.Fatalf("clientKey(%q) = %q, want %q", tc.addr, got, tc.want)
		}
	}
	if got := clientKey(nil); got != "" {
		t.Fatalf("clientKey(nil) = %q, want empty", got)
	}
	if got := clientKey(fakeConn("not-an-ip:1234")); got != "not-an-ip" {
		t.Fatalf("clientKey(unparsable) = %q", got)
	}
}

// ---------------------------------------------------------------------------
// M2: per-IP live-connection gate
// ---------------------------------------------------------------------------

func TestAdmitIPCeiling(t *testing.T) {
	s := &runtimeState{}
	key := "192.0.2.1"
	for i := 0; i < maxConnPerIP; i++ {
		if !s.admitIP(key) {
			t.Fatalf("admit %d/%d refused", i+1, maxConnPerIP)
		}
	}
	if s.admitIP(key) {
		t.Fatalf("admit %d accepted, want refusal at the ceiling", maxConnPerIP+1)
	}
	// A different key is unaffected.
	if !s.admitIP("192.0.2.2") {
		t.Fatalf("a second key was refused while the first is at its ceiling")
	}
	// Releasing one frees one slot, and the entry leaves when it empties.
	s.releaseIP(key)
	if !s.admitIP(key) {
		t.Fatalf("admit after release refused")
	}
	for i := 0; i < maxConnPerIP; i++ {
		s.releaseIP(key)
	}
	s.connLiveMu.Lock()
	_, stillThere := s.connLive[key]
	s.connLiveMu.Unlock()
	if stillThere {
		t.Fatalf("entry for %q survived its last release", key)
	}
	// Releasing a key that was never admitted is a no-op, not a panic.
	s.releaseIP("203.0.113.99")
	s.releaseIP("")
	if !s.admitIP("") {
		t.Fatalf("empty key was refused")
	}
}

func TestAdmitIPTableCap(t *testing.T) {
	s := &runtimeState{}
	for i := 0; i < maxConnClients; i++ {
		if !s.admitIP(fmt.Sprintf("10.0.%d.%d", i>>8, i&0xff)) {
			t.Fatalf("admit %d/%d refused", i+1, maxConnClients)
		}
	}
	if s.admitIP("192.0.2.250") {
		t.Fatalf("a new key was admitted past the table cap")
	}
	// An existing key can still come back under its own ceiling.
	if !s.admitIP("10.0.0.0") {
		t.Fatalf("an existing key was refused while the table is full")
	}
}

func TestAdmitIPGCSweepsStaleEntries(t *testing.T) {
	s := &runtimeState{}
	if !s.admitIP("192.0.2.1") {
		t.Fatal("admit refused")
	}
	// Backdate the entry past the idle TTL and force the sweep.
	s.connLiveMu.Lock()
	s.connLive["192.0.2.1"].last = time.Now().Add(-connLiveIdle - time.Minute)
	s.connLiveGC = time.Now().Add(-2 * time.Minute)
	s.connLiveMu.Unlock()
	if !s.admitIP("192.0.2.2") {
		t.Fatal("admit refused")
	}
	s.connLiveMu.Lock()
	_, gone := s.connLive["192.0.2.1"]
	s.connLiveMu.Unlock()
	if gone {
		t.Fatalf("stale entry survived the sweep")
	}
}

// admitConn end to end: the per-IP count is undone when the global
// semaphore is full, and releaseConn drops both counts.
func TestAdmitConnReleasesPerIPOnSemFull(t *testing.T) {
	s := &runtimeState{connSem: make(chan struct{}, 1)}
	c1 := fakeConn("192.0.2.1:1")
	c2 := fakeConn("192.0.2.1:2")
	if !s.admitConn(c1) {
		t.Fatal("first admit refused")
	}
	if s.admitConn(c2) {
		t.Fatal("second admit accepted past the 1-slot semaphore")
	}
	if !c2.closed {
		t.Fatal("refused connection was not closed")
	}
	s.connLiveMu.Lock()
	n := 0
	if e, ok := s.connLive["192.0.2.1"]; ok {
		n = e.count
	}
	s.connLiveMu.Unlock()
	if n != 1 {
		t.Fatalf("per-IP count = %d after a semaphore refusal, want 1", n)
	}
	s.releaseConn(clientKey(c1))
	s.connLiveMu.Lock()
	_, stillThere := s.connLive["192.0.2.1"]
	s.connLiveMu.Unlock()
	if stillThere {
		t.Fatalf("per-IP entry survived releaseConn")
	}
	if !s.admitConn(fakeConn("192.0.2.1:3")) {
		t.Fatal("admit after release refused")
	}
}

func TestAdmitConnPerIPCeiling(t *testing.T) {
	s := &runtimeState{connSem: make(chan struct{}, 512)}
	var conns []*fakePeerConn
	for i := 0; i < maxConnPerIP; i++ {
		c := fakeConn(fmt.Sprintf("192.0.2.1:%d", i))
		if !s.admitConn(c) {
			t.Fatalf("admit %d refused", i+1)
		}
		conns = append(conns, c)
	}
	over := fakeConn("192.0.2.1:9999")
	if s.admitConn(over) {
		t.Fatalf("33rd connection from one IP admitted")
	}
	if !over.closed {
		t.Fatal("over-ceiling connection was not closed silently")
	}
	s.releaseConn(clientKey(conns[0]))
	if !s.admitConn(fakeConn("192.0.2.1:10000")) {
		t.Fatal("admit after a release refused")
	}
}

// Concurrent admit/release under -race: the table must stay consistent and
// never admit past the ceiling for one key.
func TestAdmitIPConcurrent(t *testing.T) {
	s := &runtimeState{connSem: make(chan struct{}, 512)}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			key := fmt.Sprintf("192.0.2.%d", n)
			for i := 0; i < 200; i++ {
				if s.admitIP(key) {
					s.releaseIP(key)
				}
			}
		}(g)
	}
	wg.Wait()
	s.connLiveMu.Lock()
	left := len(s.connLive)
	s.connLiveMu.Unlock()
	if left != 0 {
		t.Fatalf("%d entries left after balanced admit/release", left)
	}
}

// ---------------------------------------------------------------------------
// M4: subscription 503 while not ready
// ---------------------------------------------------------------------------

func TestSubscriptionNotReady503(t *testing.T) {
	s := &runtimeState{port: 3000, subPath: "zhkarc"}
	resp := respondTo(t, s, "GET", "/zhkarc", "example.com")
	if !strings.Contains(statusLine(resp), " 503 ") {
		t.Fatalf("empty cachedSub = %q, want 503", statusLine(resp))
	}
	if got := headerValue(resp, "Retry-After"); got != "10" {
		t.Fatalf("Retry-After = %q, want 10", got)
	}
	if strings.Contains(resp, "vmess://") || strings.Contains(resp, "vless://") {
		t.Fatalf("503 body carried a node")
	}

	// Once the background refresh has filled it, the same endpoint is 200.
	s.cachedSub = base64.StdEncoding.EncodeToString([]byte("vless://example"))
	resp = respondTo(t, s, "GET", "/zhkarc", "example.com")
	if !strings.Contains(statusLine(resp), " 200 ") {
		t.Fatalf("filled cachedSub = %q, want 200", statusLine(resp))
	}
}

// ---------------------------------------------------------------------------
// M9: no certificate, no HY2 node -- but VLESS (and VMess) still publish
// ---------------------------------------------------------------------------

func TestNoCertMeansNoHY2Node(t *testing.T) {
	s := simBoot(t, nil)
	// Simulate "generation failed at boot": the state has no usable cert,
	// so the pin is empty.
	s.certPin = ""
	nodes := simDecode(t, s)
	for _, n := range nodes {
		if strings.HasPrefix(n, sProtoHy2+"://") {
			t.Fatalf("HY2 node published with no certificate:\n%s", strings.Join(nodes, "\n"))
		}
	}
	foundVless := false
	for _, n := range nodes {
		if strings.HasPrefix(n, sProtoVless+"://") {
			foundVless = true
		}
	}
	if !foundVless {
		t.Fatalf("VLESS node missing in the degraded subscription:\n%s", strings.Join(nodes, "\n"))
	}
}

// generateCert produces a pair X509KeyPair accepts, and ensureKeysAndCerts
// sets the pin from it.
// The engine starts without a certificate: VLESS and VMess come up, HY2
// is simply absent. This is the M9 degrade path end to end -- not just the
// subscription gate, the actual in-process engine.
func TestEngineStartsWithoutCert(t *testing.T) {
	s := simBoot(t, nil)
	// Remove the certificate the boot just generated.
	for _, name := range []string{".c1", ".c2"} {
		if err := os.Remove(stateFile(t, s.baseDir, name)); err != nil {
			t.Fatalf("remove %s: %v", name, err)
		}
	}
	s.certPin = ""
	if err := s.startEmbeddedEngine(); err != nil {
		if strings.Contains(err.Error(), "with_utls") {
			t.Skip("engine needs -tags with_utls (the production build tags)")
		}
		t.Fatalf("startEmbeddedEngine without a cert: %v", err)
	}
	s.mu.RLock()
	inst := s.boxInst
	s.mu.RUnlock()
	if inst == nil {
		t.Fatalf("engine started but boxInst is nil")
	}
	t.Cleanup(func() { _ = inst.Close() })

	// The VLESS port answers TCP (the inbound is listening); the HY2 UDP
	// port has nothing behind it.
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", s.inRealPort), 3*time.Second)
	if err != nil {
		t.Fatalf("VLESS inbound is not listening on %d: %v", s.inRealPort, err)
	}
	_ = conn.Close()
	if udpListening(t, s.hy2Port) {
		t.Fatalf("HY2 UDP port %d is listening without a certificate", s.hy2Port)
	}
}

// Control for the no-cert test: with a certificate the engine starts too,
// and the HY2 UDP port has something behind it. The UDP probe distinguishes
// "listening" (the packet is swallowed, the read times out) from "nothing
// there" (ICMP port unreachable, the read fails at once).
func TestEngineStartsWithCert(t *testing.T) {
	s := simBoot(t, nil)
	if err := s.startEmbeddedEngine(); err != nil {
		if strings.Contains(err.Error(), "with_utls") {
			t.Skip("engine needs -tags with_utls (the production build tags)")
		}
		t.Fatalf("startEmbeddedEngine with a cert: %v", err)
	}
	s.mu.RLock()
	inst := s.boxInst
	s.mu.RUnlock()
	if inst == nil {
		t.Fatalf("engine started but boxInst is nil")
	}
	t.Cleanup(func() { _ = inst.Close() })
	if !udpListening(t, s.hy2Port) {
		t.Fatalf("HY2 UDP port %d is not listening with a certificate", s.hy2Port)
	}
}

// udpListening sends one byte at a UDP port on loopback and reports whether
// something answered the bind: a listener swallows the packet (read times
// out), an empty port answers ICMP unreachable (read fails at once).
func udpListening(t *testing.T, port int) bool {
	t.Helper()
	conn, err := net.DialTimeout("udp", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
	if err != nil {
		t.Fatalf("UDP dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte{0}); err != nil {
		return false
	}
	buf := make([]byte, 1)
	_, err = conn.Read(buf)
	if err == nil {
		return true // something replied: definitely listening
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return true // swallowed: listening, nothing to say to a stray byte
	}
	return false
}

func TestGenerateCertProducesValidPair(t *testing.T) {
	dir := t.TempDir()
	s := &runtimeState{hy2SNI: "example.com"}
	certFile := dir + "/tls.crt"
	keyFile := dir + "/tls.key"
	if err := s.generateCert(certFile, keyFile); err != nil {
		t.Fatalf("generateCert: %v", err)
	}
	certPEM, ok := readStateFile(certFile)
	if !ok {
		t.Fatalf("readStateFile(cert) failed")
	}
	keyPEM, ok := readStateFile(keyFile)
	if !ok {
		t.Fatalf("readStateFile(key) failed")
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		t.Fatalf("generated pair does not parse: %v", err)
	}
}

// The pin is only set for a pair that parses: a corrupt-but-decodable cert
// must not leave a pin behind for a certificate nothing can use.
func TestCertPinRequiresValidPair(t *testing.T) {
	base := t.TempDir()
	s := lifecycleBoot(t, base)
	pin := s.certPin
	if pin == "" {
		t.Fatal("boot left no pin")
	}
	// Corrupt the certificate in place (valid base64, invalid DER) and
	// re-run the cert half of ensureKeysAndCerts via a fresh state.
	certPath := stateFile(t, base, ".c1")
	if err := os.WriteFile(certPath, []byte("enc:v2:AAAA"), 0600); err != nil {
		t.Fatalf("corrupt .c1: %v", err)
	}
	s2 := &runtimeState{envOverrides: make(map[string]string)}
	s2.baseDir = base
	s2.runtimeDir = s.runtimeDir
	// Point the second boot at the same state dir without regenerating the
	// keypair: reuse the first state's identity fields.
	s2.uuid = s.uuid
	s2.hy2SNI = s.hy2SNI
	if err := s2.ensureKeysAndCerts(); err != nil {
		t.Fatalf("ensureKeysAndCerts: %v", err)
	}
	if s2.certPin == "" {
		t.Fatalf("regeneration after corruption left no pin")
	}
	if s2.certPin == pin {
		t.Fatalf("pin unchanged after the certificate was regenerated")
	}
}

// ---------------------------------------------------------------------------
// M10: loopback-only health endpoints
// ---------------------------------------------------------------------------

func TestHealthEndpointsLoopbackOnly(t *testing.T) {
	s := &runtimeState{port: 3000, subPath: "zhkarc"}
	for _, path := range []string{"/healthz", "/health", "/ping"} {
		for _, remote := range []string{"127.0.0.1:1234", "[::1]:1234", "[::ffff:127.0.0.1]:1234"} {
			resp := respondToAs(t, s, "GET", path, "example.com", remote)
			if !strings.Contains(statusLine(resp), " 200 ") {
				t.Fatalf("GET %s from %s = %q, want 200", path, remote, statusLine(resp))
			}
			if got := strings.TrimSpace(respBody(resp)); got != "ok" {
				t.Fatalf("GET %s from %s body = %q, want ok", path, remote, got)
			}
		}
		for _, remote := range []string{"192.0.2.1:1234", "[2001:db8::1]:1234", ""} {
			resp := respondToAs(t, s, "GET", path, "example.com", remote)
			if !strings.Contains(statusLine(resp), " 404 ") {
				t.Fatalf("GET %s from %q = %q, want 404", path, remote, statusLine(resp))
			}
		}
	}
	// POST is still 405 even from loopback: the method gate runs first.
	resp := respondToAs(t, s, "POST", "/healthz", "example.com", "127.0.0.1:1")
	if !strings.Contains(statusLine(resp), " 405 ") {
		t.Fatalf("POST /healthz = %q, want 405", statusLine(resp))
	}
	// A 404 from a non-loopback peer is byte-identical to an unknown path's.
	health404 := respondToAs(t, s, "GET", "/healthz", "example.com", "192.0.2.1:1")
	unknown404 := respondToAs(t, s, "GET", "/no-such-path", "example.com", "192.0.2.1:1")
	if statusLine(health404) != statusLine(unknown404) {
		t.Fatalf("health 404 %q != unknown-path 404 %q", statusLine(health404), statusLine(unknown404))
	}
}

// ---------------------------------------------------------------------------
// M3 verification (T7 ii): a tunnel-less core, a late PUBLIC_HOST, and the
// subscription over real HTTP. No tunnel binary, no launcher -- the core
// alone, on a loopback listener.
// ---------------------------------------------------------------------------

func TestLateTunnelPublishesVmessLive(t *testing.T) {
	// Tunnel REQUESTED (TUNNEL_ENABLE=1) but not yet registered: no
	// PUBLIC_HOST at boot, so there is no vmess node -- and that is the
	// state a late connector has to rescue. (TUNNEL_ENABLE=0 would mean
	// "no tunnel at all", and adoptRelayHost correctly stays out; that
	// deployment has no connector to rescue it.)
	s := simBoot(t, map[string]string{"TUNNEL_ENABLE": "1"})
	s.connSem = make(chan struct{}, 256)
	s.limiter = newRateLimiter()
	s.stopCh = make(chan struct{})
	defer close(s.stopCh)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go s.serveFrontendListener(ln)
	base := "http://" + ln.Addr().String() + "/"

	client := &http.Client{Timeout: 5 * time.Second}
	get := func(path string) (int, string, http.Header) {
		t.Helper()
		resp, err := client.Get(base + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		return resp.StatusCode, buf.String(), resp.Header
	}

	// 1. Before any refresh the endpoint is 503 (M4), not a blocking probe.
	code, _, hdr := get(s.subPath)
	if code != 503 {
		t.Fatalf("unready subscription GET = %d, want 503", code)
	}
	if hdr.Get("Retry-After") != "10" {
		t.Fatalf("Retry-After = %q, want 10", hdr.Get("Retry-After"))
	}

	// 2. Tunnel requested but not yet registered: no vmess node.
	s.refreshSubscription()
	code, body, _ := get(s.subPath)
	if code != 200 {
		t.Fatalf("subscription GET = %d, want 200", code)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(body))
	if err != nil {
		t.Fatalf("subscription is not base64: %v", err)
	}
	if strings.Contains(string(raw), sProtoVmess+"://") {
		t.Fatalf("unregistered tunnel published a vmess node:\n%s", raw)
	}
	if !strings.Contains(string(raw), sProtoVless+"://") {
		t.Fatalf("tunnel-less boot has no VLESS node:\n%s", raw)
	}

	// 3. The connector registers late: PUBLIC_HOST appears after boot.
	t.Setenv("PUBLIC_HOST", "late-aaa.trycloudflare.com")
	t.Setenv("LINK_FAIL", "")
	s.refreshSubscription()
	code, body, _ = get(s.subPath)
	if code != 200 {
		t.Fatalf("subscription GET after late host = %d, want 200", code)
	}
	raw, err = base64.StdEncoding.DecodeString(strings.TrimSpace(body))
	if err != nil {
		t.Fatalf("subscription is not base64: %v", err)
	}
	if !strings.Contains(string(raw), sProtoVmess+"://") {
		t.Fatalf("late PUBLIC_HOST did not publish a vmess node:\n%s", raw)
	}
}

// ---------------------------------------------------------------------------
// NEW-4: the diag object carries uuid and short_id so check_disk_secrets.py
// can verify they never appear in cleartext on disk. Tested through
// diagMap (the pure-Go half of rt2) -- the C export itself needs no test,
// it only marshals this map.
// ---------------------------------------------------------------------------

func TestDiagMapCarriesUUIDAndShortID(t *testing.T) {
	app.mu.Lock()
	oldUUID, oldSID := app.uuid, app.shortID
	app.uuid = "11111111-2222-4333-8444-555555555555"
	app.shortID = "0123456789abcdef"
	app.mu.Unlock()
	defer func() {
		app.mu.Lock()
		app.uuid, app.shortID = oldUUID, oldSID
		app.mu.Unlock()
	}()

	info := app.diagMap()
	if info["uuid"] != "11111111-2222-4333-8444-555555555555" {
		t.Fatalf("diag uuid = %v", info["uuid"])
	}
	if info["short_id"] != "0123456789abcdef" {
		t.Fatalf("diag short_id = %v", info["short_id"])
	}
	// The rest of the object is unchanged: the pre-existing fields are
	// still there under both spellings.
	if info["running"] == nil || info["tunnel_up"] == nil || info["uplink_up"] == nil {
		t.Fatalf("diag lost pre-existing fields: %v", info)
	}
}

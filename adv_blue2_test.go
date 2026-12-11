// Blue team round 2 tests (red-round2.md: R9, R11, S8, S9, S2, W-new1/2/6/7).
//
// These sit next to adv_blue_test.go (round 1) and cover only what round 2
// changed, so a failure here names the round-2 fix that broke.
package main

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// R9: the access log never names the subscription path
// ---------------------------------------------------------------------------

func TestBlue2AccessLogRedactsSubPath(t *testing.T) {
	s := &runtimeState{
		subPath: "91a55b6eb6a4a39d",
		uuid:    "6999c632-602c-4e3c-a1ec-18118154e8dc",
	}
	cases := []struct{ in, want string }{
		{"/91a55b6eb6a4a39d", "/<sub>"},
		{"/91a55b6eb6a4a39d/", "/<sub>"},
		// A dead 16-hex probe path reads the same: in the log it is
		// indistinguishable from the live one, so it gets the same
		// placeholder.
		{"/2fa02b08988ccb07", "/<sub>"},
		{"/91a55b6eb6a4a39d?token=s3cr3t", "/<sub>?token=***"},
		{"/robots.txt?token=abc&x=1", "/robots.txt?token=***&x=1"},
		{"/6999c632-602c-4e3c-a1ec-18118154e8dc", "/<uuid>"},
		{"/journal", "/journal"},
		{"/assets/app.css?v=b8734ca3", "/assets/app.css?v=b8734ca3"},
		{"/", "/"},
	}
	for _, c := range cases {
		if got := s.redactLogTarget(c.in); got != c.want {
			t.Errorf("redactLogTarget(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	if got := s.redactLogReferer("https://example.test/91a55b6eb6a4a39d"); got != "https://example.test/<sub>" {
		t.Errorf("redactLogReferer = %q", got)
	}

	// End to end: a real fetch of the live path writes a line with the
	// placeholder, not the path.
	dir := t.TempDir()
	s.accessLog = newAccessLog(dir)
	req := &requestHead{
		method: "GET", target: "/91a55b6eb6a4a39d", proto: "HTTP/1.1",
		headers:   map[string]string{"user-agent": "curl/8.5.0"},
		logStatus: 200, logBytes: 588,
	}
	s.logAccess(nil, req)
	s.accessLog.Close()
	raw, err := os.ReadFile(filepath.Join(dir, accessLogName))
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	if strings.Contains(string(raw), "91a55b6eb6a4a39d") {
		t.Fatalf("log still names the subscription path:\n%s", raw)
	}
	if !strings.Contains(string(raw), `"GET /<sub> HTTP/1.1" 200 588`) {
		t.Fatalf("log line is not the redacted fetch:\n%s", raw)
	}
}

func TestBlue2AccessLogMode0600AndErrorLog(t *testing.T) {
	dir := t.TempDir()
	log := newAccessLog(dir)
	log.Write("203.0.113.9", "GET", "/", "HTTP/1.1", 200, 1632, "", "curl/8.5.0")
	log.Close()

	info, err := os.Stat(filepath.Join(dir, accessLogName))
	if err != nil {
		t.Fatalf("stat access.log: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("access.log mode = %o, want 0600", info.Mode().Perm())
	}
	errRaw, err := os.ReadFile(filepath.Join(dir, errorLogName))
	if err != nil {
		t.Fatalf("read error.log: %v", err)
	}
	if !strings.Contains(string(errRaw), "[notice]") || !strings.Contains(string(errRaw), "nginx/1.24.0") {
		t.Fatalf("error.log is not a startup notice:\n%s", errRaw)
	}
	einfo, err := os.Stat(filepath.Join(dir, errorLogName))
	if err != nil {
		t.Fatalf("stat error.log: %v", err)
	}
	if einfo.Mode().Perm() != 0600 {
		t.Fatalf("error.log mode = %o, want 0600", einfo.Mode().Perm())
	}
}

// ---------------------------------------------------------------------------
// S8: site dates are anchored, not drifting with the clock
// ---------------------------------------------------------------------------

func TestBlue2SiteAnchorFrozen(t *testing.T) {
	id := newSiteIdentity("test-secret", "example.com")
	a := id.anchor()
	if !a.Equal(id.anchor()) {
		t.Fatalf("anchor moved between calls: %v vs %v", a, id.anchor())
	}
	if !a.Before(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("anchor %v is not safely in the past", a)
	}
	dates := id.postDates(a, 5)
	if len(dates) == 0 {
		t.Fatalf("no post dates at the anchor")
	}
	if !dates[0].Before(a) {
		t.Fatalf("newest post %v is not before the anchor %v", dates[0], a)
	}
	if again := id.postDates(a, 5); len(again) != len(dates) {
		t.Fatalf("post dates moved between calls")
	} else {
		for i := range dates {
			if !dates[i].Equal(again[i]) {
				t.Fatalf("post date %d moved: %v vs %v", i, dates[i], again[i])
			}
		}
	}

	// The served pages agree with each other: the landing page's mtime, the
	// content pages and the sitemap are all computed from the same anchor,
	// so a restart (or a new day) moves none of them.
	s := &runtimeState{}
	pages1 := s.contentPages()
	pages2 := s.contentPages()
	if len(pages1) != len(pages2) {
		t.Fatalf("content pages changed between calls: %d vs %d", len(pages1), len(pages2))
	}
	for i := range pages1 {
		if pages1[i].path != pages2[i].path || !pages1[i].modified.Equal(pages2[i].modified) ||
			!bytes.Equal(pages1[i].body, pages2[i].body) {
			t.Fatalf("content page %d changed between calls", i)
		}
	}
}

// ---------------------------------------------------------------------------
// S9: sid / spx / obfs password come from the private key, not the UUID
// ---------------------------------------------------------------------------

func testKeyHMAC(t *testing.T, key []byte, label string) string {
	t.Helper()
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(label))
	return hex.EncodeToString(mac.Sum(nil))
}

func TestBlue2KeyDerivedSidSpxObfs(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	raw := priv.Bytes()
	privB64 := base64.RawURLEncoding.EncodeToString(raw)
	uuid := "6999c632-602c-4e3c-a1ec-18118154e8dc"
	s := &runtimeState{uuid: uuid, privateKey: privB64}

	// Not the old UUID derivations.
	oldSid := hex.EncodeToString(func() []byte { sum := sha256.Sum256([]byte(uuid + "|sid")); return sum[:8] }())
	oldSpx := hex.EncodeToString(func() []byte { sum := sha256.Sum256([]byte(uuid + "|spx")); return sum[:6] }())
	oldObfs := hex.EncodeToString(func() []byte { sum := sha256.Sum256([]byte(uuid + "|obfs")); return sum[:] }())[:16]
	if got := s.derivedShortID(); got == oldSid {
		t.Fatalf("sid is still UUID-derived: %s", got)
	}
	if got := s.derivedSpx(); got == oldSpx {
		t.Fatalf("spx is still UUID-derived: %s", got)
	}
	if got := s.derivedObfsPassword(); got == oldObfs {
		t.Fatalf("obfs password is still UUID-derived: %s", got)
	}

	// Exactly the keyed derivations, and stable.
	if got, want := s.derivedShortID(), testKeyHMAC(t, raw, "short-id")[:16]; got != want {
		t.Fatalf("sid = %s, want %s", got, want)
	}
	if got, want := s.derivedSpx(), testKeyHMAC(t, raw, "spx")[:12]; got != want {
		t.Fatalf("spx = %s, want %s", got, want)
	}
	if got, want := s.derivedObfsPassword(), testKeyHMAC(t, raw, "obfs-password")[:16]; got != want {
		t.Fatalf("obfs = %s, want %s", got, want)
	}
	if s.derivedShortID() != s.derivedShortID() || s.derivedObfsPassword() != s.derivedObfsPassword() {
		t.Fatalf("keyed derivations are not stable")
	}

	// Two keypairs give different values for the same IP/UUID.
	priv2, _ := ecdh.X25519().GenerateKey(rand.Reader)
	s2 := &runtimeState{uuid: uuid, privateKey: base64.RawURLEncoding.EncodeToString(priv2.Bytes())}
	if s2.derivedShortID() == s.derivedShortID() || s2.derivedObfsPassword() == s.derivedObfsPassword() {
		t.Fatalf("keyed derivations do not differ across keypairs")
	}
}

func TestBlue2SealedSidSpxKept(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	privB64 := base64.RawURLEncoding.EncodeToString(priv.Bytes())
	pubB64 := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	blob, _ := json.Marshal(map[string]string{
		"k": privB64, "v": pubB64, "s": "0011223344556677", "x": "aabbccddeeff",
	})
	enc := "# state v1\n" + base64.StdEncoding.EncodeToString(blob) + "\n"

	dir := t.TempDir()
	stateDir := filepath.Join(dir, ".local", "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("mkdir state: %v", err)
	}
	s := &runtimeState{
		baseDir: dir, runtimeDir: stateDir,
		uuid: "6999c632-602c-4e3c-a1ec-18118154e8dc",
	}
	if err := writeSealedState(s.statePath("state.dat"), []byte(enc)); err != nil {
		t.Fatalf("seed .c5: %v", err)
	}
	if err := s.ensureKeysAndCerts(); err != nil {
		t.Fatalf("ensureKeysAndCerts: %v", err)
	}
	// Sealed values win: an existing deployment keeps its sid/spx, so the
	// new derivation costs it no rotation.
	if s.shortID != "0011223344556677" {
		t.Fatalf("shortID = %q, want the sealed value", s.shortID)
	}
	if s.spx != "aabbccddeeff" {
		t.Fatalf("spx = %q, want the sealed value", s.spx)
	}
}

// ---------------------------------------------------------------------------
// S2: fresh HY2 certificates no longer claim to be bing
// ---------------------------------------------------------------------------

func TestBlue2CertCommonName(t *testing.T) {
	dir := t.TempDir()
	s := &runtimeState{hy2SNI: "www.bing.com"}
	certFile := filepath.Join(dir, "tls.crt")
	keyFile := filepath.Join(dir, "tls.key")
	if err := s.generateCert(certFile, keyFile); err != nil {
		t.Fatalf("generateCert: %v", err)
	}
	certPEM, ok := readStateFile(certFile)
	if !ok {
		t.Fatalf("cert was not written")
	}
	keyPEM, ok := readStateFile(keyFile)
	if !ok {
		t.Fatalf("key was not written")
	}
	cert, err := x509.ParseCertificate(mustDER(t, certPEM))
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	_ = keyPEM
	if cert.Subject.CommonName != "localhost" {
		t.Fatalf("CN = %q, want localhost", cert.Subject.CommonName)
	}
	if len(cert.DNSNames) != 1 || cert.DNSNames[0] != "localhost" {
		t.Fatalf("SANs = %v, want [localhost]", cert.DNSNames)
	}
}

func mustDER(t *testing.T, pem []byte) []byte {
	t.Helper()
	var clean strings.Builder
	for _, l := range strings.Split(string(pem), "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "-----") {
			clean.WriteString(l)
		}
	}
	der, err := base64.StdEncoding.DecodeString(clean.String())
	if err != nil {
		t.Fatalf("decode cert: %v", err)
	}
	return der
}

// ---------------------------------------------------------------------------
// R11: the retired server answers exactly like the live core
// ---------------------------------------------------------------------------

// blue2Resp is one raw HTTP response, headers in wire order.
type blue2Resp struct {
	status int
	order  []string
	vals   map[string]string
	body   []byte
}

func blue2ReadResp(t *testing.T, br *bufio.Reader, headOnly bool) blue2Resp {
	t.Helper()
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status line: %v", err)
	}
	var proto string
	var status int
	if _, err := fmt.Sscanf(strings.TrimSpace(line), "%s %d", &proto, &status); err != nil {
		t.Fatalf("parse status line %q: %v", line, err)
	}
	resp := blue2Resp{status: status, vals: map[string]string{}}
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read header: %v", err)
		}
		l = strings.TrimRight(l, "\r\n")
		if l == "" {
			break
		}
		name, value, _ := strings.Cut(l, ":")
		name = strings.TrimSpace(name)
		resp.order = append(resp.order, name)
		resp.vals[name] = strings.TrimSpace(value)
	}
	if headOnly || status == 304 {
		return resp
	}
	n := 0
	if v := resp.vals["Content-Length"]; v != "" {
		fmt.Sscanf(v, "%d", &n)
	}
	if n > 0 {
		resp.body = make([]byte, n)
		if _, err := io.ReadFull(br, resp.body); err != nil {
			t.Fatalf("read body: %v", err)
		}
	}
	return resp
}

// blue2Live drives the live core's respond() in-process and returns the raw
// response, the way it would go on the wire.
func blue2Live(t *testing.T, s *runtimeState, method, target string, headers map[string]string) blue2Resp {
	t.Helper()
	var rb strings.Builder
	rb.WriteString(method + " " + target + " HTTP/1.1\r\n")
	rb.WriteString("Host: example.test\r\n")
	rb.WriteString("Connection: keep-alive\r\n")
	for k, v := range headers {
		rb.WriteString(k + ": " + v + "\r\n")
	}
	rb.WriteString("\r\n")
	_, req, err := readRequestHead(bufio.NewReader(strings.NewReader(rb.String())))
	if err != nil {
		t.Fatalf("parse request %s %s: %v", method, target, err)
	}
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	s.respond(bw, req, true)
	_ = bw.Flush()
	return blue2ReadResp(t, bufio.NewReader(&buf), method == "HEAD")
}

// blue2Retired sends one request to a running retired server and returns the
// raw response.
func blue2Retired(t *testing.T, port int, method, target string, headers map[string]string) blue2Resp {
	t.Helper()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
	if err != nil {
		t.Fatalf("dial retired: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var rb strings.Builder
	rb.WriteString(method + " " + target + " HTTP/1.1\r\n")
	rb.WriteString("Host: example.test\r\n")
	rb.WriteString("Connection: keep-alive\r\n")
	for k, v := range headers {
		rb.WriteString(k + ": " + v + "\r\n")
	}
	rb.WriteString("\r\n")
	if _, err := conn.Write([]byte(rb.String())); err != nil {
		t.Fatalf("write request: %v", err)
	}
	return blue2ReadResp(t, bufio.NewReader(conn), method == "HEAD")
}

func blue2CompareResp(t *testing.T, what string, live, ret blue2Resp) {
	t.Helper()
	if live.status != ret.status {
		t.Errorf("%s: status live=%d retired=%d", what, live.status, ret.status)
	}
	if !bytes.Equal(live.body, ret.body) {
		t.Errorf("%s: body differs (live %d bytes, retired %d bytes)", what, len(live.body), len(ret.body))
	}
	// Header order and values, except Date (the clock) -- a restart must
	// not change anything else.
	filter := func(r blue2Resp) ([]string, map[string]string) {
		var order []string
		vals := map[string]string{}
		for _, name := range r.order {
			if name == "Date" {
				continue
			}
			order = append(order, name)
			vals[name] = r.vals[name]
		}
		return order, vals
	}
	liveOrder, liveVals := filter(live)
	retOrder, retVals := filter(ret)
	if strings.Join(liveOrder, ",") != strings.Join(retOrder, ",") {
		t.Errorf("%s: header order differs\n live:    %v\n retired: %v", what, liveOrder, retOrder)
	}
	for name, want := range liveVals {
		if got := retVals[name]; got != want {
			t.Errorf("%s: header %s live=%q retired=%q", what, name, want, got)
		}
	}
	for name := range retVals {
		if _, ok := liveVals[name]; !ok {
			t.Errorf("%s: retired sends extra header %s=%q", what, name, retVals[name])
		}
	}
}

func TestBlue2RetiredHeaderParity(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	// One state for both sides, so dates, asset versions and robots rules
	// are the same values -- any difference left is the server, not the
	// identity.
	s := &runtimeState{}
	dir := t.TempDir()
	p := filepath.Join(dir, "app.py")
	script := s.buildRetiredServer(p)
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatalf("write retired server: %v", err)
	}
	if out, err := exec.Command("python3", "-m", "py_compile", p).CombinedOutput(); err != nil {
		t.Fatalf("retired server does not compile: %v\n%s", err, out)
	}
	port := freePort(t)
	startRetired(t, dir, port)
	waitServing(t, port, 10*time.Second)

	journalEntry := ""
	if pages := s.contentPages(); len(pages) > 0 {
		journalEntry = pages[0].path
	}
	if journalEntry == "" {
		t.Fatalf("no journal entry to test")
	}
	etag := blue2Live(t, s, "GET", "/", nil).vals["ETag"]
	cases := []struct {
		method, target string
		headers        map[string]string
	}{
		{"GET", "/", nil},
		{"GET", "/journal", nil},
		{"GET", "/about", nil},
		{"GET", "/work", nil},
		{"GET", journalEntry, nil},
		{"GET", "/assets/app.css", nil},
		{"GET", "/assets/fonts/inter-subset.woff2", nil},
		{"GET", "/assets/img/mark.svg", nil},
		{"GET", "/favicon.svg", nil},
		{"GET", "/favicon.ico", nil},
		{"GET", "/apple-touch-icon.png", nil},
		{"GET", "/robots.txt", nil},
		{"GET", "/sitemap.xml", nil},
		{"GET", "/index.html", nil},
		{"POST", "/", nil},
		{"GET", "/nope", nil},
		{"GET", "/", map[string]string{"Range": "bytes=0-9"}},
		{"GET", "/", map[string]string{"If-None-Match": etag}},
		{"HEAD", "/", nil},
	}
	for _, c := range cases {
		what := c.method + " " + c.target
		if len(c.headers) > 0 {
			for k, v := range c.headers {
				what += " [" + k + "=" + v + "]"
			}
		}
		live := blue2Live(t, s, c.method, c.target, c.headers)
		ret := blue2Retired(t, port, c.method, c.target, c.headers)
		blue2CompareResp(t, what, live, ret)
	}
}

// The keep-alive budget: the 100th response on a connection closes it, the
// way nginx's keepalive_requests=100 does. One connection, 100 requests,
// then EOF.
func blue2KeepAliveBudget(t *testing.T, port int) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	for i := 1; i <= 100; i++ {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: example.test\r\nConnection: keep-alive\r\n\r\n")
		resp := blue2ReadResp(t, br, false)
		if resp.status != 200 {
			t.Fatalf("request %d: status %d, want 200", i, resp.status)
		}
		if i < 100 && resp.vals["Connection"] != "keep-alive" {
			t.Fatalf("request %d: Connection = %q, want keep-alive", i, resp.vals["Connection"])
		}
		if i == 100 && resp.vals["Connection"] != "close" {
			t.Fatalf("request 100: Connection = %q, want close", resp.vals["Connection"])
		}
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := br.ReadByte(); err != io.EOF {
		t.Fatalf("after the 100th response the connection is still open (read err = %v)", err)
	}
}

func TestBlue2RetiredKeepAliveBudgetPython(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	s := &runtimeState{}
	dir := t.TempDir()
	p := filepath.Join(dir, "app.py")
	if err := os.WriteFile(p, []byte(s.buildRetiredServer(p)), 0o755); err != nil {
		t.Fatalf("write retired server: %v", err)
	}
	port := freePort(t)
	startRetired(t, dir, port)
	waitServing(t, port, 10*time.Second)
	blue2KeepAliveBudget(t, port)
}

func TestBlue2RetiredKeepAliveBudgetNode(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not available")
	}
	s := &runtimeState{}
	dir := t.TempDir()
	p := filepath.Join(dir, "index.js")
	if err := os.WriteFile(p, []byte(s.buildRetiredServer(p)), 0o755); err != nil {
		t.Fatalf("write retired node server: %v", err)
	}
	port := freePort(t)
	cmd := exec.Command("node", "index.js", "--port", fmt.Sprint(port))
	cmd.Dir = dir
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start retired node server: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	waitServing(t, port, 10*time.Second)
	blue2KeepAliveBudget(t, port)
}

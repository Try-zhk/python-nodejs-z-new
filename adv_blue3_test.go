// Blue team round 3 tests (red-round3.md: R12, R13, R14, W-new8, W-new11).
//
// These sit next to adv_blue2_test.go and cover only what round 3 changed,
// so a failure here names the round-3 fix that broke.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sbtls "github.com/sagernet/sing-box/common/tls"
)

// ---------------------------------------------------------------------------
// R12: log redaction matches the secrets, not their shapes
// ---------------------------------------------------------------------------

func TestBlue3AccessLogRedactsBypasses(t *testing.T) {
	t.Setenv("ACCESS_TOKEN", "TOKREF999")
	s := &runtimeState{
		subPath: "af709bdf3004871c",
		uuid:    "6999c632-602c-4e3c-a1ec-18118154e8dc",
	}
	cases := []struct{ in, want string }{
		// The original seven shapes still redact.
		{"/af709bdf3004871c", "/<sub>"},
		{"/af709bdf3004871c/", "/<sub>"},
		{"/2fa02b08988ccb07", "/<sub>"},
		{"/af709bdf3004871c?token=s3cr3t", "/<sub>?token=***"},
		{"/robots.txt?token=abc&x=1", "/robots.txt?token=***&x=1"},
		{"/6999c632-602c-4e3c-a1ec-18118154e8dc", "/<uuid>"},
		{"/journal", "/journal"},
		{"/assets/app.css?v=b8734ca3", "/assets/app.css?v=b8734ca3"},
		{"/", "/"},
		// Bypass 2: the live path hidden in an arbitrary query value.
		{"/?next=/af709bdf3004871c", "/?next=/<sub>"},
		{"/?next=af709bdf3004871c", "/?next=<sub>"},
		{"/?return_to=/af709bdf3004871c&x=1", "/?return_to=/<sub>&x=1"},
		// Bypass 3: the live path percent-encoded, once and twice.
		{"/%61f709bdf3004871c", "/<sub>"},
		{"/%2561f709bdf3004871c", "/<sub>"},
		{"/%32fa02b08988ccb07", "/<sub>"},
		// Uppercase hex is the same path.
		{"/AF709BDF3004871C", "/<sub>"},
		// The token value itself, wherever it sits -- not just after token=.
		{"/?next=TOKREF999", "/?next=***"},
		{"/af709bdf3004871c?token=TOKREF999", "/<sub>?token=***"},
		// An ordinary percent-encoded URL stays byte-identical: only a
		// line where decoding reveals a secret is normalised.
		{"/journal/%32%30%32%36", "/journal/%32%30%32%36"},
	}
	for _, c := range cases {
		if got := s.redactLogTarget(c.in); got != c.want {
			t.Errorf("redactLogTarget(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	referers := []struct{ in, want string }{
		// Bypass 1: a token= in the referer slot.
		{"http://127.0.0.1:18080/af709bdf3004871c?token=TOKREF999",
			"http://127.0.0.1:18080/<sub>?token=***"},
		{"http://127.0.0.1:18080/af709bdf3004871c?token=s3cr3t-value",
			"http://127.0.0.1:18080/<sub>?token=***"},
		{"http://127.0.0.1:18080/%61f709bdf3004871c",
			"http://127.0.0.1:18080/<sub>"},
		{"https://example.test/6999c632-602c-4e3c-a1ec-18118154e8dc",
			"https://example.test/<uuid>"},
		{"https://example.test/journal", "https://example.test/journal"},
	}
	for _, c := range referers {
		if got := s.redactLogReferer(c.in); got != c.want {
			t.Errorf("redactLogReferer(%q) = %q, want %q", c.in, got, c.want)
		}
	}

	// End to end: the three bypass requests leave no secret in the file.
	dir := t.TempDir()
	s.accessLog = newAccessLog(dir)
	for _, target := range []string{
		"/?next=/af709bdf3004871c",
		"/%61f709bdf3004871c",
		"/about",
	} {
		req := &requestHead{
			method: "GET", target: target, proto: "HTTP/1.1",
			headers: map[string]string{
				"user-agent": "curl/8.5.0",
				"referer":    "http://127.0.0.1:18080/af709bdf3004871c?token=TOKREF999",
			},
			logStatus: 200, logBytes: 588,
		}
		s.logAccess(nil, req)
	}
	s.accessLog.Close()
	raw, err := os.ReadFile(filepath.Join(dir, accessLogName))
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	for _, secret := range []string{"af709bdf3004871c", "TOKREF999", "%61f709bdf3004871c"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("log still contains %q:\n%s", secret, raw)
		}
	}
	if !strings.Contains(string(raw), `"GET /?next=/<sub> HTTP/1.1" 200 588`) {
		t.Fatalf("query bypass was not redacted to the placeholder:\n%s", raw)
	}
}

// ---------------------------------------------------------------------------
// R13: reason phrases and malformed requests match the live server
// ---------------------------------------------------------------------------

// blue3Resp is one raw HTTP response, headers in wire order, with the
// reason phrase kept (blue2Resp drops it, which is how R13 slipped past).
type blue3Resp struct {
	status int
	reason string
	order  []string
	vals   map[string]string
	body   []byte
}

func blue3ReadResp(t *testing.T, br *bufio.Reader, headOnly bool) blue3Resp {
	t.Helper()
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status line: %v", err)
	}
	line = strings.TrimRight(line, "\r\n")
	parts := strings.SplitN(line, " ", 3)
	if len(parts) != 3 {
		t.Fatalf("status line %q has no reason phrase", line)
	}
	var status int
	if _, err := fmt.Sscanf(parts[1], "%d", &status); err != nil {
		t.Fatalf("parse status line %q: %v", line, err)
	}
	resp := blue3Resp{status: status, reason: parts[2], vals: map[string]string{}}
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

// blue3Live drives the live core's respond() in-process and returns the raw
// response including its reason phrase.
func blue3Live(t *testing.T, s *runtimeState, method, target string, headers map[string]string) blue3Resp {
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
	return blue3ReadResp(t, bufio.NewReader(&buf), method == "HEAD")
}

// blue3LiveMalformed is the live answer to a request its parser rejects:
// the serve loop writes the 400 error page with a nil request.
func blue3LiveMalformed(t *testing.T, s *runtimeState) blue3Resp {
	t.Helper()
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	s.writeError(bw, nil, 400, false)
	_ = bw.Flush()
	return blue3ReadResp(t, bufio.NewReader(&buf), false)
}

// blue3RetiredRaw sends raw bytes to a running retired server and returns
// the raw response.
func blue3RetiredRaw(t *testing.T, port int, raw string) blue3Resp {
	t.Helper()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
	if err != nil {
		t.Fatalf("dial retired: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(raw)); err != nil {
		t.Fatalf("write request: %v", err)
	}
	return blue3ReadResp(t, bufio.NewReader(conn), false)
}

func blue3CompareResp(t *testing.T, what string, live, ret blue3Resp) {
	t.Helper()
	if live.status != ret.status || live.reason != ret.reason {
		t.Errorf("%s: status live=%d %q retired=%d %q", what, live.status, live.reason, ret.status, ret.reason)
	}
	if !bytes.Equal(live.body, ret.body) {
		t.Errorf("%s: body differs (live %d bytes, retired %d bytes)", what, len(live.body), len(ret.body))
	}
	filter := func(r blue3Resp) ([]string, map[string]string) {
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

func blue3StartRetiredPython(t *testing.T, port int) {
	t.Helper()
	s := &runtimeState{}
	dir := t.TempDir()
	p := filepath.Join(dir, "app.py")
	if err := os.WriteFile(p, []byte(s.buildRetiredServer(p)), 0o755); err != nil {
		t.Fatalf("write retired server: %v", err)
	}
	if out, err := exec.Command("python3", "-m", "py_compile", p).CombinedOutput(); err != nil {
		t.Fatalf("retired server does not compile: %v\n%s", err, out)
	}
	startRetired(t, dir, port)
	waitServing(t, port, 10*time.Second)
}

func blue3StartRetiredNode(t *testing.T, port int) {
	t.Helper()
	s := &runtimeState{}
	dir := t.TempDir()
	p := filepath.Join(dir, "index.js")
	if err := os.WriteFile(p, []byte(s.buildRetiredServer(p)), 0o755); err != nil {
		t.Fatalf("write retired server: %v", err)
	}
	if out, err := exec.Command("node", "--check", p).CombinedOutput(); err != nil {
		t.Fatalf("retired node server does not parse: %v\n%s", err, out)
	}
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
}

func TestBlue3ReasonPhrases(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	s := &runtimeState{}
	cases := []struct {
		method, target string
		headers        map[string]string
	}{
		{"POST", "/", nil},
		{"PUT", "/", nil},
		{"OPTIONS", "/", nil},
		{"GET", "/", map[string]string{"Range": "bytes=999999-"}},
		{"GET", "/nope", nil},
		{"GET", "/index.html", nil},
	}
	pyPort := freePort(t)
	blue3StartRetiredPython(t, pyPort)
	var nodePort int
	if _, err := exec.LookPath("node"); err == nil {
		nodePort = freePort(t)
		blue3StartRetiredNode(t, nodePort)
	}
	for _, c := range cases {
		what := c.method + " " + c.target
		live := blue3Live(t, s, c.method, c.target, c.headers)
		// The retired side takes the same request over the wire.
		var rb strings.Builder
		rb.WriteString(c.method + " " + c.target + " HTTP/1.1\r\n")
		rb.WriteString("Host: example.test\r\n")
		rb.WriteString("Connection: keep-alive\r\n")
		for k, v := range c.headers {
			rb.WriteString(k + ": " + v + "\r\n")
		}
		rb.WriteString("\r\n")
		blue3CompareResp(t, what+" (python)", live, blue3RetiredRaw(t, pyPort, rb.String()))
		if nodePort != 0 {
			blue3CompareResp(t, what+" (node)", live, blue3RetiredRaw(t, nodePort, rb.String()))
		}
	}
}

func TestBlue3MalformedRequests(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	s := &runtimeState{}
	pyPort := freePort(t)
	blue3StartRetiredPython(t, pyPort)
	var nodePort int
	if _, err := exec.LookPath("node"); err == nil {
		nodePort = freePort(t)
		blue3StartRetiredNode(t, nodePort)
	}
	// Each raw input is one the live parser rejects with a 400 nginx page.
	// "FOO" parses fine but is an unknown method: live answers 405.
	malformed := []struct{ name, raw string }{
		{"bad header line", "GET / HTTP/1.1\r\nBad Header Line\r\nHost: example.test\r\n\r\n"},
		{"bad version", "GET / HTTX/1.1\r\nHost: example.test\r\n\r\n"},
		{"garbage line", "GARBAGE\r\n\r\n"},
		{"invalid percent escape", "GET /%zz HTTP/1.1\r\nHost: example.test\r\n\r\n"},
		{"duplicate host", "GET / HTTP/1.1\r\nHost: example.test\r\nHost: example.test\r\n\r\n"},
	}
	for _, c := range malformed {
		live := blue3LiveMalformed(t, s)
		blue3CompareResp(t, c.name+" (python)", live, blue3RetiredRaw(t, pyPort, c.raw))
		if nodePort != 0 {
			blue3CompareResp(t, c.name+" (node)", live, blue3RetiredRaw(t, nodePort, c.raw))
		}
	}
	// Unknown method: live 405, not the retired server's old 501.
	// Python matches it exactly. Node used to close here -- its parser
	// rejected unknown methods outright, so its 405 closed the connection
	// where live kept it alive (the one parser-forced difference). The
	// shim-owns-all-heads rewrite parses every head itself, so an unknown
	// method now goes through the method gate like live and Python: the
	// Node answer is compared against live with no override.
	live := blue3Live(t, s, "FOO", "/", nil)
	raw := "FOO / HTTP/1.1\r\nHost: example.test\r\nConnection: keep-alive\r\n\r\n"
	blue3CompareResp(t, "unknown method (python)", live, blue3RetiredRaw(t, pyPort, raw))
	if nodePort != 0 {
		blue3CompareResp(t, "unknown method (node)", live, blue3RetiredRaw(t, nodePort, raw))
	}
}

// ---------------------------------------------------------------------------
// R14: the subscription pin is a DER hash; sing-box 1.14.4 only checks SPKI
// ---------------------------------------------------------------------------

func TestBlue3PinIsDerNotSpki(t *testing.T) {
	dir := t.TempDir()
	s := &runtimeState{runtimeDir: dir, hy2SNI: "www.bing.com"}
	if err := s.ensureKeysAndCerts(); err != nil {
		t.Fatalf("ensureKeysAndCerts: %v", err)
	}
	if s.certPin == "" {
		t.Fatalf("no pin was set")
	}
	certFile := s.statePath("tls.crt")
	certPEM, ok := readStateFile(certFile)
	if !ok {
		t.Fatalf("cert was not written")
	}
	der := mustDER(t, certPEM)
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	// The subscription pin is the SHA-256 of the whole DER certificate.
	derSum := sha256.Sum256(der)
	derHex := strings.ToUpper(hex.EncodeToString(derSum[:]))
	if s.certPin != derHex {
		t.Fatalf("certPin = %q, want DER hash %q", s.certPin, derHex)
	}
	// The SPKI hash is a different value for the same certificate.
	spki, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	spkiSum := sha256.Sum256(spki)
	if bytes.Equal(derSum[:], spkiSum[:]) {
		t.Fatalf("DER and SPKI hashes coincide; the test proves nothing")
	}
	// sing-box 1.14.4's only pin check is VerifyPublicKeySHA256, which
	// compares the public-key hash: the DER pin fails it, the SPKI pin
	// passes it. That is the whole of R14 at the sing-box layer.
	if err := sbtls.VerifyPublicKeySHA256([][]byte{derSum[:]}, [][]byte{der}); err == nil {
		t.Fatalf("sing-box accepted the DER pin as a public-key pin")
	} else if !strings.Contains(err.Error(), "unrecognized remote public key") {
		t.Fatalf("DER pin failed with an unexpected error: %v", err)
	}
	if err := sbtls.VerifyPublicKeySHA256([][]byte{spkiSum[:]}, [][]byte{der}); err != nil {
		t.Fatalf("sing-box rejected the SPKI pin: %v", err)
	}
}

// ---------------------------------------------------------------------------
// W-new8: retirement removes the error log too
// ---------------------------------------------------------------------------

func TestBlue3RetireRemovesErrorLog(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "app.py")
	if err := os.WriteFile(target, []byte("#!/usr/bin/env python3\n"), 0o755); err != nil {
		t.Fatalf("seed: %v", err)
	}
	stateDir := filepath.Join(dir, ".local", "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("mkdir state: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "error.log"), []byte("2026/12/10 02:52:57 [notice] 24176#0: nginx/1.24.0\n"), 0o600); err != nil {
		t.Fatalf("seed error.log: %v", err)
	}
	oldDir, oldLog := app.runtimeDir, app.accessLog
	app.runtimeDir = stateDir
	app.accessLog = newAccessLog(stateDir)
	defer func() {
		app.runtimeDir, app.accessLog = oldDir, oldLog
	}()
	retireLauncher(target)
	if _, err := os.Stat(filepath.Join(stateDir, "error.log")); !os.IsNotExist(err) {
		t.Fatalf("error.log survived the rewrite")
	}
}

// ---------------------------------------------------------------------------
// W-new11: the anchor year is picked per deployment, not fixed to 2026
// ---------------------------------------------------------------------------

func TestBlue3AnchorYearSpread(t *testing.T) {
	years := map[int]bool{}
	for i := 0; i < 40; i++ {
		id := newSiteIdentity(fmt.Sprintf("secret-%d", i), "example.com")
		a := id.anchor()
		if !a.Equal(id.anchor()) {
			t.Fatalf("anchor moved between calls for identity %d", i)
		}
		y := a.Year()
		if y < 2024 || y > 2026 {
			t.Fatalf("anchor year %d out of range 2024..2026", y)
		}
		years[y] = true
	}
	if len(years) < 2 {
		t.Fatalf("all 40 anchors land in one year %v; the family marker is still there", years)
	}
}

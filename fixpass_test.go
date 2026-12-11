// Fix-pass tests: one test per repaired finding, with the boundary and
// failure-path cases the original reports only exercised once (or never).
// Fake UUIDs, IPs and keys only; nothing here touches a real deployment.
package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// hasVmess reports whether the decoded subscription carries a vmess node.
func hasVmess(t *testing.T, s *runtimeState) bool {
	t.Helper()
	for _, line := range simDecode(t, s) {
		if strings.HasPrefix(line, "vmess://") {
			return true
		}
	}
	return false
}

// tunnelBoot boots with the relay tunnel on and up, the way rt0 leaves it
// when the connector is alive at startup.
func tunnelBoot(t *testing.T, env map[string]string) *runtimeState {
	t.Helper()
	s := simBoot(t, env)
	s.tunnelUp = true
	s.argoDomain = "sim-aaa.trycloudflare.com"
	s.tunnelMode = "quick"
	return s
}

// --- M2: a connector that dies mid-run must stop being published --------

// Every terminal LINK_FAIL reason must suppress the vmess node on the next
// refresh, while the direct nodes stay. warming (and empty/unknown) must not.
func TestRefreshDropsDeadVmessAllReasons(t *testing.T) {
	for _, reason := range []string{"refused", "download", "load", "start", "cpu", "stopped"} {
		// Clear any LINK_FAIL a previous iteration left behind: the value
		// is read live from the environment on every refresh.
		t.Setenv("LINK_FAIL", "")
		s := tunnelBoot(t, map[string]string{
			"TUNNEL_ENABLE": "1",
			"PUBLIC_HOST":   "sim-aaa.trycloudflare.com",
		})
		if !hasVmess(t, s) {
			t.Fatalf("LINK_FAIL unset: no vmess node to begin with")
		}
		t.Setenv("LINK_FAIL", reason)
		if hasVmess(t, s) {
			t.Fatalf("LINK_FAIL=%q: dead vmess node still published", reason)
		}
		if s.tunnelUp {
			t.Fatalf("LINK_FAIL=%q: tunnelUp still true after refresh", reason)
		}
		if got := s.tunnelErr; got != reason {
			t.Fatalf("LINK_FAIL=%q: tunnelErr=%q, want %q", reason, got, reason)
		}
		// The direct nodes must survive: the deployment is still healthy.
		lines := simDecode(t, s)
		if len(lines) != 2 {
			t.Fatalf("LINK_FAIL=%q: got %d nodes, want 2 direct", reason, len(lines))
		}
		if !strings.HasPrefix(lines[0], "vless://") || !strings.HasPrefix(lines[1], "hysteria2://") {
			t.Fatalf("LINK_FAIL=%q: direct nodes wrong: %v", reason, lines)
		}
	}
}

func TestRefreshKeepsVmessWhenWarming(t *testing.T) {
	for _, reason := range []string{"", "warming", "WARMING", "something-unknown"} {
		t.Setenv("LINK_FAIL", reason)
		s := tunnelBoot(t, map[string]string{
			"TUNNEL_ENABLE": "1",
			"PUBLIC_HOST":   "sim-aaa.trycloudflare.com",
		})
		if !hasVmess(t, s) {
			t.Fatalf("LINK_FAIL=%q: vmess node wrongly suppressed", reason)
		}
		if !s.tunnelUp {
			t.Fatalf("LINK_FAIL=%q: tunnelUp wrongly cleared", reason)
		}
	}
}

// Death at different times: the connector dies after several healthy
// refreshes, and the very next refresh must drop the node -- not the one
// after, and not never.
func TestRefreshDropsDeadVmessAfterHealthyRefreshes(t *testing.T) {
	s := tunnelBoot(t, map[string]string{
		"TUNNEL_ENABLE": "1",
		"PUBLIC_HOST":   "sim-aaa.trycloudflare.com",
	})
	for i := 0; i < 3; i++ {
		if !hasVmess(t, s) {
			t.Fatalf("refresh %d: vmess node missing while healthy", i)
		}
	}
	t.Setenv("LINK_FAIL", "stopped")
	if hasVmess(t, s) {
		t.Fatalf("first refresh after death still published the node")
	}
}

// Recovery: the connector comes back and the host clears LINK_FAIL, and the
// next refresh re-adopts the domain and publishes the node again -- without
// a restart.
func TestRefreshRecoversVmessWhenLinkReturns(t *testing.T) {
	s := tunnelBoot(t, map[string]string{
		"TUNNEL_ENABLE": "1",
		"PUBLIC_HOST":   "sim-aaa.trycloudflare.com",
	})
	t.Setenv("LINK_FAIL", "stopped")
	if hasVmess(t, s) {
		t.Fatalf("dead vmess node still published")
	}
	t.Setenv("LINK_FAIL", "")
	if !hasVmess(t, s) {
		t.Fatalf("vmess node did not return after LINK_FAIL cleared")
	}
	if !s.tunnelUp {
		t.Fatalf("tunnelUp did not return after LINK_FAIL cleared")
	}
}

// A death that arrives while the tunnel is off changes nothing: no vmess
// node exists to suppress, and the direct nodes are untouched.
func TestRefreshDeadLinkWithTunnelOffIsNoop(t *testing.T) {
	s := simBoot(t, nil)
	t.Setenv("LINK_FAIL", "cpu")
	lines := simDecode(t, s)
	if len(lines) != 2 {
		t.Fatalf("tunnel-off + LINK_FAIL=cpu: got %d nodes, want 2", len(lines))
	}
}

// --- M1: the access log must exist once initConfig has run ---------------

func TestAccessLogDirExistsAfterInitConfig(t *testing.T) {
	s := simBoot(t, nil)
	if s.runtimeDir == "" {
		t.Fatalf("runtimeDir is empty after initConfig")
	}
	// The struct creation rt0 used to do before initConfig saw an empty
	// runtimeDir and created nothing; after initConfig the directory is
	// real, so this is the creation the fixed rt0 does -- and the first
	// write must actually produce the file.
	s.accessLog = newAccessLog(s.runtimeDir)
	s.accessLog.Write("203.0.113.9", "GET", "/", "HTTP/1.1", 200, 3, "-", "test-agent")
	raw, err := os.ReadFile(filepath.Join(s.runtimeDir, "access.log"))
	if err != nil {
		t.Fatalf("access.log was not created: %v", err)
	}
	if !strings.Contains(string(raw), "GET / HTTP/1.1") || !strings.Contains(string(raw), "203.0.113.9") {
		t.Fatalf("access.log has the wrong content:\n%s", raw)
	}
}

// --- M9: findFreePort must fail loudly when the range is exhausted ------

func TestFindFreePortExhausted(t *testing.T) {
	// Occupy the whole range, then ask for a port in it.
	var held []net.Listener
	for p := 50100; p < 50103; p++ {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			t.Fatalf("occupy %d: %v", p, err)
		}
		held = append(held, ln)
	}
	defer func() {
		for _, ln := range held {
			if ln != nil {
				_ = ln.Close()
			}
		}
	}()
	if port, err := findFreePort(50100, 50103, nil); err == nil {
		t.Fatalf("exhausted range returned port %d with no error", port)
	} else if !strings.Contains(err.Error(), "50100") {
		t.Fatalf("error %q does not name the range", err)
	}

	// One port free in the middle of the range: it must be the one returned.
	_ = held[1].Close()
	held[1] = nil
	if port, err := findFreePort(50100, 50103, nil); err != nil || port != 50101 {
		t.Fatalf("one free port: got %d, err %v, want 50101", port, err)
	}

	// The avoid map still applies.
	if port, err := findFreePort(50100, 50103, map[int]bool{50101: true}); err == nil {
		t.Fatalf("avoided the only free port but got %d", port)
	}
}

// initConfig must fail (not silently bind a taken port) when the argo port
// range is fully occupied, and must succeed again once a port frees up.
func TestInitConfigFailsWhenArgoRangeExhausted(t *testing.T) {
	type heldPort struct {
		port int
		ln   net.Listener
	}
	var held []heldPort
	for p := 18800; p < 18900; p++ {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			// Already held by something else still counts as occupied.
			t.Logf("port %d already held: %v", p, err)
			continue
		}
		held = append(held, heldPort{p, ln})
	}
	defer func() {
		for _, h := range held {
			if h.ln != nil {
				_ = h.ln.Close()
			}
		}
	}()

	base := t.TempDir()
	for k, v := range map[string]string{
		"SERVER_IP":   simIP,
		"SERVER_PORT": "10385",
		"UUID":        simUUID,
		"EXPORT_FILE": "0",
	} {
		t.Setenv(k, v)
	}
	s := &runtimeState{envOverrides: make(map[string]string)}
	s.baseDir = base
	if err := s.initConfig(); err == nil {
		t.Fatalf("initConfig succeeded with the argo range fully occupied")
	} else {
		t.Logf("initConfig error (expected): %v", err)
	}

	// Free one port: the same state must now configure, on that port.
	if len(held) == 0 {
		t.Skip("no port was held by this test, nothing to free")
	}
	freed := held[0].port
	_ = held[0].ln.Close()
	held[0].ln = nil
	if err := s.initConfig(); err != nil {
		t.Fatalf("initConfig still failing after a port freed: %v", err)
	}
	if s.argoPort != freed {
		t.Fatalf("argoPort = %d, want the freed %d", s.argoPort, freed)
	}
}

// --- M10: TLS/UDP ports are clamped to 1-65535 ----------------------------

func TestPortClamp(t *testing.T) {
	cases := []struct {
		tls, udp          string
		wantReal, wantHy2 int
	}{
		{"70000", "99999", 65535, 65535}, // above the range: clamped, not accepted
		{"65535", "65535", 65535, 65535}, // the top edge itself
		{"65536", "65536", 65535, 65535}, // one past the top
		{"443", "8443", 443, 8443},       // ordinary values pass through
		{"0", "0", 10385, 10385},         // zero still means "unset"
		{"-5", "-5", 10385, 10385},       // negative still means "unset"
		{"abc", "abc", 10385, 10385},     // unparsable still means "unset"
		{"", "", 10385, 10385},           // empty still means "unset"
	}
	for _, tc := range cases {
		s := simBoot(t, map[string]string{"TLS_PORT": tc.tls, "UDP_PORT": tc.udp})
		if s.realityPort != tc.wantReal || s.hy2Port != tc.wantHy2 {
			t.Errorf("TLS_PORT=%q UDP_PORT=%q: reality=%d hy2=%d, want %d/%d",
				tc.tls, tc.udp, s.realityPort, s.hy2Port, tc.wantReal, tc.wantHy2)
		}
	}
}

// --- L16: DEBUG_LOG=1 sealed in .c7 must enable debug logging ------------

func TestDebugEnabledReadsSealedConfig(t *testing.T) {
	old := app.envOverrides
	defer func() { app.envOverrides = old }()

	// The process environment still counts.
	t.Setenv("DEBUG_LOG", "1")
	if !debugEnabled() {
		t.Fatalf("DEBUG_LOG=1 in the process environment did not enable debug")
	}
	t.Setenv("DEBUG_LOG", "")
	if debugEnabled() {
		t.Fatalf("DEBUG_LOG empty still enabled debug")
	}

	// The sealed config (.c7 lands in envOverrides) is the case that was
	// broken: buildEnv never saw it.
	app.envOverrides = map[string]string{"DEBUG_LOG": "1"}
	if !debugEnabled() {
		t.Fatalf("DEBUG_LOG=1 in envOverrides did not enable debug")
	}
	for _, v := range []string{"true", "yes", "on", " TRUE "} {
		app.envOverrides = map[string]string{"DEBUG_LOG": v}
		if !debugEnabled() {
			t.Fatalf("DEBUG_LOG=%q did not enable debug", v)
		}
	}
	for _, v := range []string{"0", "false", "no", "off", ""} {
		app.envOverrides = map[string]string{"DEBUG_LOG": v}
		if debugEnabled() {
			t.Fatalf("DEBUG_LOG=%q enabled debug", v)
		}
	}
}

// --- L17: environment UUIDs must be well-formed v4 ------------------------

func TestEnvUUIDShapeValidation(t *testing.T) {
	derived := uuidFromSeed("ip|" + simIP)

	valid := []string{
		"11111111-2222-4333-8444-555555555555", // simUUID
		"AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE", // upper case
		"aaaaaaaa-bbbb-4ccc-9ddd-eeeeeeeeeeee", // variant 9
		"aaaaaaaa-bbbb-4ccc-addd-eeeeeeeeeeee", // variant a
		"aaaaaaaa-bbbb-4ccc-bddd-eeeeeeeeeeee", // variant b
	}
	for _, v := range valid {
		s := simBoot(t, map[string]string{"UUID": v})
		if s.uuid != v {
			t.Errorf("valid UUID %q: got uuid %q", v, s.uuid)
		}
	}

	invalid := []string{
		"not-a-uuid",
		"12345678-1234-1234-1234-123456789abc",  // version 1, not 4
		"11111111-2222-3333-8444-555555555555",  // version 3
		"11111111-2222-4333-0444-555555555555",  // variant 0
		"11111111-2222-4333-c444-555555555555",  // variant c
		"11111111-2222-4333-8444-55555555555",   // one hex short
		"11111111-2222-4333-8444-5555555555555", // one hex long
		"111111112222-4333-8444-555555555555",   // dash in the wrong place
		"zzzzzzzz-2222-4333-8444-555555555555",  // non-hex
		"correcthorsebatterystaple",             // a password, not a UUID
	}
	for _, v := range invalid {
		s := simBoot(t, map[string]string{"UUID": v})
		if s.uuid == v {
			t.Errorf("invalid UUID %q was accepted verbatim", v)
		}
		if s.uuid != derived {
			t.Errorf("invalid UUID %q: fell back to %q, want derived %q", v, s.uuid, derived)
		}
	}
}

// The fallback is per-key: a bad UUID must not shadow a good PASSWORD.
func TestEnvUUIDInvalidFallsThroughToNextKey(t *testing.T) {
	const good = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	s := simBoot(t, map[string]string{"UUID": "not-a-uuid", "PASSWORD": good})
	if s.uuid != good {
		t.Fatalf("bad UUID shadowed a good PASSWORD: uuid=%q", s.uuid)
	}
}

// A stale .c4 written by an older boot still wins as-is: the file branch is
// deliberately unvalidated ("whatever is in it wins"), so an invalid value
// already on disk is only fixed by deleting .c4. This pins that behaviour
// rather than pretending the env check covers it.
func TestStaleInvalidUUIDOnDiskStillWins(t *testing.T) {
	base := t.TempDir()
	boot := func(env map[string]string) *runtimeState {
		for k, v := range map[string]string{
			"SERVER_IP": simIP, "SERVER_PORT": "10385", "EXPORT_FILE": "0",
		} {
			t.Setenv(k, v)
		}
		for k, v := range env {
			t.Setenv(k, v)
		}
		s := &runtimeState{envOverrides: make(map[string]string)}
		s.baseDir = base
		if err := s.initConfig(); err != nil {
			t.Fatalf("initConfig: %v", err)
		}
		return s
	}
	// Seed .c4 with an invalid value, the way an old boot would have.
	boot(map[string]string{"UUID": "11111111-2222-4333-8444-555555555555"})
	idPath := filepath.Join(base, ".local", "state", ".c4")
	if err := writeSealedState(idPath, []byte("not-a-uuid\n")); err != nil {
		t.Fatalf("seed .c4: %v", err)
	}
	s2 := boot(map[string]string{"UUID": "also-not-a-uuid"})
	if s2.uuid != "not-a-uuid" {
		t.Fatalf("stale invalid .c4: got %q, want the on-disk value", s2.uuid)
	}
}

// --- L21: LF-only request heads -------------------------------------------

func TestLFOnlyRequestHead(t *testing.T) {
	raw := "GET / HTTP/1.1\nHost: example.com\nUser-Agent: test\n\n"
	br := bufio.NewReader(bytes.NewReader([]byte(raw)))
	head, req, err := readRequestHead(br)
	if err != nil {
		t.Fatalf("LF-only head: %v", err)
	}
	if len(head) == 0 || req == nil {
		t.Fatalf("LF-only head returned no request")
	}
	if req.method != "GET" || req.path != "/" || req.headers["host"] != "example.com" {
		t.Fatalf("LF-only head parsed as %+v", req)
	}
	if req.headers["user-agent"] != "test" {
		t.Fatalf("LF-only header lost: %+v", req.headers)
	}

	// Through the router: an LF-only GET / is a 200, not a silent close.
	req2, err := parseRequestHead([]byte(raw))
	if err != nil {
		t.Fatalf("parse LF-only: %v", err)
	}
	s := &runtimeState{port: 3000, subPath: "zhkarc"}
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	s.respond(bw, req2, false)
	_ = bw.Flush()
	if got := statusLine(buf.String()); !strings.Contains(got, " 200 ") {
		t.Fatalf("LF-only GET / = %q, want 200", got)
	}
}

func TestRequestHeadLineEndings(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string // expected Host value
	}{
		{"crlf", "GET / HTTP/1.1\r\nHost: a.example\r\n\r\n", "a.example"},
		{"lf-only", "GET / HTTP/1.1\nHost: a.example\n\n", "a.example"},
		{"mixed", "GET / HTTP/1.1\r\nHost: a.example\n\n", "a.example"},
		{"lf-then-crlf", "GET / HTTP/1.1\nHost: a.example\r\n\r\n", "a.example"},
	}
	for _, tc := range cases {
		br := bufio.NewReader(bytes.NewReader([]byte(tc.raw)))
		_, req, err := readRequestHead(br)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if req.headers["host"] != tc.want {
			t.Errorf("%s: host=%q, want %q", tc.name, req.headers["host"], tc.want)
		}
	}

	// A lone CR inside a header value must survive normalisation.
	br := bufio.NewReader(bytes.NewReader([]byte(
		"GET / HTTP/1.1\r\nX-Test: a\rb\r\nHost: a.example\r\n\r\n")))
	_, req, err := readRequestHead(br)
	if err != nil {
		t.Fatalf("lone-CR value: %v", err)
	}
	if req.headers["x-test"] != "a\rb" {
		t.Fatalf("lone CR in a value was mangled: %q", req.headers["x-test"])
	}
}

// --- L19: Host-less index redirects ---------------------------------------

func TestRedirectNeedsHostVariants(t *testing.T) {
	s := &runtimeState{port: 3000, subPath: "zhkarc"}
	for _, path := range []string{"/index.html", "/home/index.html", "/home/"} {
		req := &requestHead{method: "GET", path: path, headers: map[string]string{}}
		var buf bytes.Buffer
		bw := bufio.NewWriter(&buf)
		if !s.redirectIndex(bw, req, false) {
			t.Fatalf("%s without Host: no response written", path)
		}
		_ = bw.Flush()
		if got := statusLine(buf.String()); !strings.Contains(got, " 400 ") {
			t.Fatalf("%s without Host = %q, want 400", path, got)
		}
	}
	// A malformed Host is the same as no Host: previously it also fell
	// through to a 200 homepage.
	req := &requestHead{method: "GET", path: "/index.html", headers: map[string]string{"host": "exa mple.com"}}
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	if !s.redirectIndex(bw, req, false) {
		t.Fatalf("malformed Host: no response written")
	}
	_ = bw.Flush()
	if got := statusLine(buf.String()); !strings.Contains(got, " 400 ") {
		t.Fatalf("malformed Host /index.html = %q, want 400", got)
	}
	// With a Host, the 301 is unchanged.
	for _, tc := range []struct{ path, loc string }{
		{"/index.html", "Location: http://example.com/\r\n"},
		{"/home/index.html", "Location: http://example.com/home/\r\n"},
		{"/home/", "Location: http://example.com/home\r\n"},
	} {
		req := &requestHead{method: "GET", path: tc.path, headers: map[string]string{"host": "example.com"}}
		buf.Reset()
		bw := bufio.NewWriter(&buf)
		if !s.redirectIndex(bw, req, false) {
			t.Fatalf("%s with Host: no redirect", tc.path)
		}
		_ = bw.Flush()
		if !strings.Contains(buf.String(), tc.loc) {
			t.Fatalf("%s with Host: missing %q:\n%s", tc.path, tc.loc, buf.String())
		}
	}
}

// --- L13: damaged sealed state is damage, not plaintext -------------------

func TestReadStateFileDamagedSealed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".c4")

	// Valid sealed: still reads.
	if err := writeSealedState(path, []byte("hello\n")); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if got, ok := readStateFile(path); !ok || string(got) != "hello\n" {
		t.Fatalf("valid sealed: got %q, ok=%v", got, ok)
	}

	// Prefix + invalid base64: damaged, not plaintext. Must report false
	// AND leave the bytes alone (no "wash" into a sealed-looking file).
	bad := []byte("enc:v2:AAAA-not-valid-base64-!!!!")
	if err := os.WriteFile(path, bad, 0600); err != nil {
		t.Fatalf("seed bad: %v", err)
	}
	if got, ok := readStateFile(path); ok {
		t.Fatalf("damaged sealed read as ok: %q", got)
	}
	after, _ := os.ReadFile(path)
	if string(after) != string(bad) {
		t.Fatalf("damaged file was rewritten: %q", after)
	}

	// Prefix + valid base64 + bad tag (tampered ciphertext): same verdict.
	sealed, _ := sealState([]byte("value"))
	tampered := []byte(string(sealed))
	tampered[len(tampered)-3] ^= 0x01
	if err := os.WriteFile(path, tampered, 0600); err != nil {
		t.Fatalf("seed tampered: %v", err)
	}
	if got, ok := readStateFile(path); ok {
		t.Fatalf("tampered sealed read as ok: %q", got)
	}
	after, _ = os.ReadFile(path)
	if string(after) != string(tampered) {
		t.Fatalf("tampered file was rewritten")
	}

	// Truncated sealed body: same verdict.
	if err := os.WriteFile(path, []byte("enc:v2:AAAA"), 0600); err != nil {
		t.Fatalf("seed truncated: %v", err)
	}
	if _, ok := readStateFile(path); ok {
		t.Fatalf("truncated sealed read as ok")
	}

	// Plaintext still migrates (the upgrade path L13 must not break).
	plain := []byte("12345678-1234-4333-8444-123456789abc\n")
	if err := os.WriteFile(path, plain, 0600); err != nil {
		t.Fatalf("seed plain: %v", err)
	}
	if got, ok := readStateFile(path); !ok || string(got) != string(plain) {
		t.Fatalf("plaintext: got %q, ok=%v", got, ok)
	}
	after, _ = os.ReadFile(path)
	if !strings.HasPrefix(string(after), "enc:v2:") {
		t.Fatalf("plaintext was not migrated to sealed form")
	}

	// Empty file: still the old behaviour (empty plaintext, ok).
	if err := os.WriteFile(path, []byte{}, 0600); err != nil {
		t.Fatalf("seed empty: %v", err)
	}
	if got, ok := readStateFile(path); !ok || len(got) != 0 {
		t.Fatalf("empty file: got %q, ok=%v", got, ok)
	}
}

// --- L12: certificates self-heal ------------------------------------------

func TestCertSelfHealMatrix(t *testing.T) {
	boot := func() (*runtimeState, string) {
		s := simBoot(t, nil)
		return s, filepath.Join(s.baseDir, ".local", "state")
	}
	// (a) A healthy pair is untouched: same pin, same bytes.
	s, dir := boot()
	pin0 := s.certPin
	cert0, _ := os.ReadFile(filepath.Join(dir, ".c1"))
	key0, _ := os.ReadFile(filepath.Join(dir, ".c2"))
	s2 := rebootState(s)
	if err := s2.ensureKeysAndCerts(); err != nil {
		t.Fatalf("healthy re-ensure: %v", err)
	}
	if s2.certPin != pin0 {
		t.Fatalf("healthy pair: pin changed %q -> %q", pin0, s2.certPin)
	}
	cert1, _ := os.ReadFile(filepath.Join(dir, ".c1"))
	key1, _ := os.ReadFile(filepath.Join(dir, ".c2"))
	if string(cert1) != string(cert0) || string(key1) != string(key0) {
		t.Fatalf("healthy pair was rewritten")
	}

	// (b) Truncated key (0 bytes): regenerated, pin changes, pair valid.
	if err := os.WriteFile(filepath.Join(dir, ".c2"), []byte{}, 0600); err != nil {
		t.Fatalf("truncate key: %v", err)
	}
	s3 := rebootState(s)
	if err := s3.ensureKeysAndCerts(); err != nil {
		t.Fatalf("truncated key re-ensure: %v", err)
	}
	if s3.certPin == "" || s3.certPin == pin0 {
		t.Fatalf("truncated key: pin=%q (was %q), expected a new pin", s3.certPin, pin0)
	}
	if _, err := tls.X509KeyPair(mustReadState(t, filepath.Join(dir, ".c1")), mustReadState(t, filepath.Join(dir, ".c2"))); err != nil {
		t.Fatalf("regenerated pair after truncated key does not parse: %v", err)
	}

	// (c) Corrupted certificate (sealed bytes flipped): regenerated.
	s4, dir4 := boot()
	pin4 := s4.certPin
	raw, _ := os.ReadFile(filepath.Join(dir4, ".c1"))
	raw[len(raw)-3] ^= 0x01
	if err := os.WriteFile(filepath.Join(dir4, ".c1"), raw, 0600); err != nil {
		t.Fatalf("corrupt cert: %v", err)
	}
	s5 := rebootState(s4)
	if err := s5.ensureKeysAndCerts(); err != nil {
		t.Fatalf("corrupted cert re-ensure: %v", err)
	}
	if s5.certPin == "" || s5.certPin == pin4 {
		t.Fatalf("corrupted cert: pin=%q (was %q), expected a new pin", s5.certPin, pin4)
	}
	if _, err := tls.X509KeyPair(mustReadState(t, filepath.Join(dir4, ".c1")), mustReadState(t, filepath.Join(dir4, ".c2"))); err != nil {
		t.Fatalf("regenerated pair after corrupted cert does not parse: %v", err)
	}

	// (d) Mismatched pair: a valid cert from one boot, a valid key from
	// another. Both parse alone; together they must be rejected and the
	// pair regenerated.
	_, dirA := boot()
	sB, dirB := boot()
	certA, _ := os.ReadFile(filepath.Join(dirA, ".c1"))
	if err := os.WriteFile(filepath.Join(dirB, ".c1"), certA, 0600); err != nil {
		t.Fatalf("mismatch seed: %v", err)
	}
	s6 := rebootState(sB)
	if err := s6.ensureKeysAndCerts(); err != nil {
		t.Fatalf("mismatched pair re-ensure: %v", err)
	}
	if s6.certPin == sB.certPin {
		t.Fatalf("mismatched pair: pin unchanged, pair was not regenerated")
	}
	if _, err := tls.X509KeyPair(mustReadState(t, filepath.Join(dirB, ".c1")), mustReadState(t, filepath.Join(dirB, ".c2"))); err != nil {
		t.Fatalf("regenerated pair after mismatch does not parse: %v", err)
	}

	// (e) Missing key file: regenerated.
	s7, dir7 := boot()
	pin7 := s7.certPin
	if err := os.Remove(filepath.Join(dir7, ".c2")); err != nil {
		t.Fatalf("remove key: %v", err)
	}
	s8 := rebootState(s7)
	if err := s8.ensureKeysAndCerts(); err != nil {
		t.Fatalf("missing key re-ensure: %v", err)
	}
	if s8.certPin == "" || s8.certPin == pin7 {
		t.Fatalf("missing key: pin=%q (was %q)", s8.certPin, pin7)
	}

	// (f) Plaintext (pre-seal) PEM pair: still accepted, not regenerated.
	s9, dir9 := boot()
	pin9 := s9.certPin
	certPEM, ok1 := readStateFile(filepath.Join(dir9, ".c1"))
	keyPEM, ok2 := readStateFile(filepath.Join(dir9, ".c2"))
	if !ok1 || !ok2 {
		t.Fatalf("read plaintext pair: %v %v", ok1, ok2)
	}
	if err := os.WriteFile(filepath.Join(dir9, ".c1"), certPEM, 0600); err != nil {
		t.Fatalf("write plain cert: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir9, ".c2"), keyPEM, 0600); err != nil {
		t.Fatalf("write plain key: %v", err)
	}
	s10 := rebootState(s9)
	if err := s10.ensureKeysAndCerts(); err != nil {
		t.Fatalf("plaintext pair re-ensure: %v", err)
	}
	if s10.certPin != pin9 {
		t.Fatalf("plaintext pair: pin changed %q -> %q", pin9, s10.certPin)
	}
}

// rebootState returns a fresh state pointing at an existing state dir, the
// way a second boot sees it: same base, same runtime dir, same identity.
// A bare &runtimeState{} would leave runtimeDir empty and make statePath
// resolve against the working directory instead of the state dir.
func rebootState(src *runtimeState) *runtimeState {
	s := &runtimeState{envOverrides: make(map[string]string)}
	s.baseDir = src.baseDir
	s.runtimeDir = src.runtimeDir
	s.uuid = src.uuid
	return s
}

func mustReadState(t *testing.T, path string) []byte {
	t.Helper()
	raw, ok := readStateFile(path)
	if !ok {
		t.Fatalf("readStateFile(%s) failed", path)
	}
	return raw
}

// --- L18: stopCh under -race -----------------------------------------------

func TestStopChanNoRace(t *testing.T) {
	s := &runtimeState{envOverrides: make(map[string]string)}
	s.stopCh = make(chan struct{})

	done := make(chan struct{})
	// Readers: the exact pattern the notify/serve loops use.
	for i := 0; i < 4; i++ {
		go func() {
			for {
				select {
				case <-s.stopChan():
				case <-done:
					return
				default:
				}
			}
		}()
	}
	// Writer: close + nil + recreate, the way rt1/abortStart/rt0 do it.
	for i := 0; i < 200; i++ {
		s.mu.Lock()
		ch := s.stopCh
		if ch != nil {
			close(ch)
			s.stopCh = nil
		} else {
			s.stopCh = make(chan struct{})
		}
		s.mu.Unlock()
	}
	close(done)
}

// stopChan must return the current channel, and reflect a recreation.
func TestStopChanTracksRecreation(t *testing.T) {
	s := &runtimeState{envOverrides: make(map[string]string)}
	s.stopCh = make(chan struct{})
	first := s.stopChan()
	if first == nil {
		t.Fatalf("stopChan returned nil for a live channel")
	}
	s.mu.Lock()
	close(s.stopCh)
	s.stopCh = nil
	s.mu.Unlock()
	if got := s.stopChan(); got != nil {
		t.Fatalf("stopChan after close+nil = %v, want nil", got)
	}
	s.mu.Lock()
	s.stopCh = make(chan struct{})
	s.mu.Unlock()
	second := s.stopChan()
	if second == nil || second == first {
		t.Fatalf("stopChan after recreate did not return the new channel")
	}
}

// --- G1: an empty value in the env file or profile must not overwrite a
// value an earlier source already holds ---------------------------------
//
// A `.c7` line like `API_PATH=` (or a JSON profile entry `"API_PATH": ""`)
// used to write "" into envOverrides, wiping the launcher file's value
// out of the snapshot -- the core then fell back to the derived
// subscription path. A blank entry means "not set here", not "clear it".
func TestLoadProfileAndEnvFileSkipsEmptyValues(t *testing.T) {
	// JSON branch: empty and null entries must not overwrite, a real
	// entry still lands.
	s := &runtimeState{envOverrides: map[string]string{
		"API_PATH": "zhkarc",
		"GOOD":     "keep",
	}}
	s.baseDir = t.TempDir()
	s.loadProfileAndEnvFile(`{"API_PATH": "", "GOOD": "", "NEW": "val", "NULLKEY": null}`)
	if got := s.envOverrides["API_PATH"]; got != "zhkarc" {
		t.Fatalf("JSON branch: API_PATH = %q, want %q (empty entry overwrote it)", got, "zhkarc")
	}
	if got := s.envOverrides["GOOD"]; got != "keep" {
		t.Fatalf("JSON branch: GOOD = %q, want %q (empty entry overwrote it)", got, "keep")
	}
	if got := s.envOverrides["NEW"]; got != "val" {
		t.Fatalf("JSON branch: NEW = %q, want %q", got, "val")
	}
	if _, ok := s.envOverrides["NULLKEY"]; ok {
		t.Fatalf("JSON branch: NULLKEY present, want absent (null must not invent a value)")
	}

	// Env-file branch: a blank line in the .c7 must not overwrite, a
	// real line still lands. (The file is re-sealed on disk by the load;
	// that happens in the temp dir, not in a real state dir.)
	base := t.TempDir()
	if err := os.WriteFile(filepath.Join(base, ".c7"),
		[]byte("API_PATH=\nGOOD2=keep2\n# comment\n\n"), 0600); err != nil {
		t.Fatalf("writing test .c7: %v", err)
	}
	s2 := &runtimeState{envOverrides: map[string]string{"API_PATH": "zhkarc"}}
	s2.baseDir = base
	s2.loadProfileAndEnvFile("")
	if got := s2.envOverrides["API_PATH"]; got != "zhkarc" {
		t.Fatalf("env-file branch: API_PATH = %q, want %q (blank line overwrote it)", got, "zhkarc")
	}
	if got := s2.envOverrides["GOOD2"]; got != "keep2" {
		t.Fatalf("env-file branch: GOOD2 = %q, want %q", got, "keep2")
	}
}

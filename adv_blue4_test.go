// Blue team round 4 tests (red-round4.md: R15, R15-adjacent parser edges).
//
// These sit next to adv_blue3_test.go and cover only what round 4 changed,
// so a failure here names the round-4 fix that broke. Live answers are
// driven through the real parser (readRequestHead + respond) with the same
// branches serveFrontend applies for a bad or oversized head, so the
// retired servers are compared against what the live port actually sends.
package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"testing"
)

// blue4LiveRaw drives the live core for one raw request, including the
// serveFrontend branches for a rejected or oversized head.
func blue4LiveRaw(t *testing.T, s *runtimeState, raw string) blue3Resp {
	t.Helper()
	_, req, err := readRequestHead(bufio.NewReader(strings.NewReader(raw)))
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	switch {
	case err == errHeadTooLarge:
		s.writeError(bw, nil, 431, false)
	case err != nil:
		s.writeError(bw, nil, 400, false)
	case headerTooMany([]byte(raw)):
		s.writeError(bw, nil, 400, false)
	default:
		s.respond(bw, req, req.keepAlive)
	}
	_ = bw.Flush()
	return blue3ReadResp(t, bufio.NewReader(&buf), false)
}

func TestBlue4RetiredR15(t *testing.T) {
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
	long := strings.Repeat("a", 5000)
	// One raw request per case, exactly as the red-round-4 battery sends
	// it: status, reason, header order/values (sans Date) and body must
	// match the live port on both retired templates.
	cases := []struct{ name, raw string }{
		// R15(a): both templates diverged.
		{"version trailing garbage", "GET / HTTP/1.1 extra\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"HTTP/1.2", "GET / HTTP/1.2\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"HTTP/1.9", "GET / HTTP/1.9\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"HTTP/1. empty minor", "GET / HTTP/1.\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"absolute-form", "GET http://127.0.0.1:18080/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"absolute-form with query", "GET http://127.0.0.1:18080/journal?y=1 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"encoded journal %6a", "GET /%6aournal HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"encoded journal upper %6A", "GET /%6Aournal HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"backslash path", "GET /journal\\x HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"long path 5000", "GET /" + long + " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"POST long path 5000", "POST /" + long + " HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"},
		// R15(b): Node only (llhttp accepts what live rejects, or the
		// reverse); the Python side must stay green on the same inputs.
		{"HTTP/2.0", "GET / HTTP/2.0\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"double space reqline", "GET  / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"two-part reqline", "GET /\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"empty-target", "GET  HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"double slash //journal", "GET //journal HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"dot /./journal", "GET /./journal HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"dotdot /journal/../about", "GET /journal/../about HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"LF-only endings", "GET / HTTP/1.1\nHost: x\nConnection: close\n\n"},
		{"no Host http11", "GET / HTTP/1.1\r\nConnection: close\r\n\r\n"},
		{"Host space before colon", "GET / HTTP/1.1\r\nHost : x\r\nConnection: close\r\n\r\n"},
		// R15(c): Python only (Host with a space before the colon).
		{"robots Host-space", "GET /robots.txt HTTP/1.1\r\nHost : x\r\nConnection: close\r\n\r\n"},
		{"robots no-Host", "GET /robots.txt HTTP/1.1\r\nConnection: close\r\n\r\n"},
		{"sitemap no-Host no-Conn", "GET /sitemap.xml HTTP/1.1\r\n\r\n"},
		{"Connection space-before-colon", "GET / HTTP/1.1\r\nHost: x\r\nConnection : close\r\n\r\n"},
		{"dup Connection keep-alive,close", "GET / HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\nConnection: close\r\n\r\n"},
		{"dup Connection close,keep-alive", "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\nConnection: keep-alive\r\n\r\n"},
		{"leading-space Host line", "GET / HTTP/1.1\r\n Host: x\r\nConnection: close\r\n\r\n"},
		{"Host tab-before-colon", "GET / HTTP/1.1\r\nHost\t: x\r\nConnection: close\r\n\r\n"},
		{"trailing-version keep-alive echo", "GET / HTTP/1.1 extra\r\nHost: x\r\n\r\n"},
		{"query-encoded journal", "GET /journal?x=%6a HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"method G@T", "G@T / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"header X Custom", "GET / HTTP/1.1\r\nHost: x\r\nX Custom: v\r\nConnection: close\r\n\r\n"},
		{"header empty-name", "GET / HTTP/1.1\r\nHost: x\r\n : v\r\nConnection: close\r\n\r\n"},
		{"header colon-first", "GET / HTTP/1.1\r\nHost: x\r\n: v\r\nConnection: close\r\n\r\n"},
		{"leading-CRLF+GET", "\r\nGET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"double-blank then GET", "\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"triple-blank then GET", "\r\n\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"LF double-blank then GET", "\n\nGET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"blank then bad head", "\r\n\r\nG@T / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"},
		{"blank-line then header-only", "\r\nHost: x\r\n\r\n"},
		{"index.html no-Host no-Conn", "GET /index.html HTTP/1.1\r\n\r\n"},
		{"index.html no-Host close", "GET /index.html HTTP/1.1\r\nConnection: close\r\n\r\n"},
		{"home-slash no-Host no-Conn", "GET /home/ HTTP/1.1\r\n\r\n"},
		// R15-adjacent: the live server's count and size limits, which the
		// same peek/shim layer enforces.
		{"101 headers", "GET / HTTP/1.1\r\nHost: x\r\n" + strings.Repeat("X-Pad: v\r\n", 101) + "Connection: close\r\n\r\n"},
		{"head over 16KB", "GET / HTTP/1.1\r\nHost: x\r\nX-Big: " + strings.Repeat("a", 17000) + "\r\nConnection: close\r\n\r\n"},
	}
	for _, c := range cases {
		live := blue4LiveRaw(t, s, c.raw)
		blue3CompareResp(t, c.name+" (python)", live, blue3RetiredRaw(t, pyPort, c.raw))
		if nodePort != 0 {
			blue3CompareResp(t, c.name+" (node)", live, blue3RetiredRaw(t, nodePort, c.raw))
		}
	}
}

// TestBlue4RedactDeepEncoding: W-new13 -- the redaction decodes up to six
// rounds, so a five- or six-times-encoded live path still redacts to
// "/<sub>" instead of leaving an encoded blob in the log. A seventh
// encoding still logs the blob verbatim, but the blob carries no secret
// bytes: assert the live path, the UUID and the token never appear in it.
func blue4EncodeN(s string, n int) string {
	for i := 0; i < n; i++ {
		var b strings.Builder
		for j := 0; j < len(s); j++ {
			fmt.Fprintf(&b, "%%%02x", s[j])
		}
		s = b.String()
	}
	return s
}

func TestBlue4RedactDeepEncoding(t *testing.T) {
	t.Setenv("ACCESS_TOKEN", "TOKREF999")
	s := &runtimeState{
		subPath: "af709bdf3004871c",
		uuid:    "6999c632-602c-4e3c-a1ec-18118154e8dc",
	}
	for _, depth := range []int{5, 6} {
		if got := s.redactLogTarget(blue4EncodeN("/af709bdf3004871c", depth)); got != "/<sub>" {
			t.Errorf("depth %d full encode: got %q, want \"/<sub>\"", depth, got)
		}
		// Only the first byte encoded that many times, the rest plain.
		partial := "/" + blue4EncodeN("%61", depth-1) + "f709bdf3004871c"
		if got := s.redactLogTarget(partial); got != "/<sub>" {
			t.Errorf("depth %d partial encode: got %q, want \"/<sub>\"", depth, got)
		}
	}
	for _, depth := range []int{7, 8} {
		got := s.redactLogTarget(blue4EncodeN("/af709bdf3004871c", depth))
		for _, secret := range []string{"af709bdf3004871c", "6999c632-602c-4e3c-a1ec-18118154e8dc", "TOKREF999"} {
			if strings.Contains(got, secret) {
				t.Errorf("depth %d: log line still carries %q: %q", depth, secret, got)
			}
		}
	}
}

// TestBlue4BakedErrorPages: the 414/431 nginx pages are baked into the
// retired site (and the fallback), so a retired server answers them from
// data, not from a synthesised guess.
func TestBlue4BakedErrorPages(t *testing.T) {
	s := &runtimeState{}
	for _, site := range []retiredSite{s.buildRetiredSite(), mustBlue4FallbackSite(t, s)} {
		for field, status := range map[string]int{"uritoolarge": 414, "headertoolarge": 431} {
			var got string
			if field == "uritoolarge" {
				got = site.URITooLarge
			} else {
				got = site.HeaderTooLarge
			}
			raw, err := base64.StdEncoding.DecodeString(got)
			if err != nil {
				t.Fatalf("%s: not base64: %v", field, err)
			}
			if !bytes.Equal(raw, nginxErrorPage(status)) {
				t.Errorf("%s: baked body %q, want nginxErrorPage(%d)", field, raw, status)
			}
		}
	}
}

func mustBlue4FallbackSite(t *testing.T, s *runtimeState) retiredSite {
	t.Helper()
	// retiredFallback returns the rendered server; the site blob is the
	// JSON inside it. Extract and parse it rather than assuming the
	// fields are present.
	rendered := s.retiredFallback("/tmp/x.py")
	start := strings.Index(rendered, "SITE_JSON = r'''")
	if start < 0 {
		t.Fatal("fallback python server has no SITE_JSON blob")
	}
	rest := rendered[start+len("SITE_JSON = r'''"):]
	end := strings.Index(rest, "'''")
	if end < 0 {
		t.Fatal("fallback SITE_JSON blob is unterminated")
	}
	var site retiredSite
	if err := json.Unmarshal([]byte(rest[:end]), &site); err != nil {
		t.Fatalf("fallback SITE_JSON does not parse: %v", err)
	}
	return site
}

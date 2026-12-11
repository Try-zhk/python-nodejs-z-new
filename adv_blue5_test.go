//go:build linux

// Blue team round 5 tests (red-round5.md: R16, R17, S-new2, W-new15, W-new16).
//
// These sit next to adv_blue4_test.go and cover only what round 5 changed,
// so a failure here names the round-5 fix that broke. Live answers are
// driven through the real parser (readRequestHead + respond) with the same
// branches serveFrontend applies, so the retired servers are compared
// against what the live port actually sends.
package main

import (
	"bufio"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// blue5ReadAllResponses dials a retired server, writes raw, and returns
// every complete response that arrives before the connection closes or
// the window runs out. One-response readers cannot see R17: the phantom
// 400 arrives after the real response, on the same connection.
func blue5ReadAllResponses(t *testing.T, port int, raw string) []blue3Resp {
	t.Helper()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
	if err != nil {
		t.Fatalf("dial retired: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	if _, err := conn.Write([]byte(raw)); err != nil {
		t.Fatalf("write request: %v", err)
	}
	var out []blue3Resp
	br := bufio.NewReader(conn)
	for {
		// Peek: a clean close ends the list; a live keep-alive socket
		// with nothing more to say ends it on the deadline instead.
		if _, err := br.Peek(1); err != nil {
			break
		}
		out = append(out, blue3ReadResp(t, br, false))
	}
	return out
}

func blue5CompareAll(t *testing.T, what string, live []blue3Resp, ret []blue3Resp) {
	t.Helper()
	if len(ret) != len(live) {
		t.Errorf("%s: retired sent %d response(s), live sent %d", what, len(ret), len(live))
		for i, r := range ret {
			t.Errorf("%s: retired response %d: %d %q (%d body bytes)", what, i+1, r.status, r.reason, len(r.body))
		}
		return
	}
	for i := range live {
		blue3CompareResp(t, fmt.Sprintf("%s (response %d)", what, i+1), live[i], ret[i])
	}
}

// TestBlue5RetiredExpectContinue: R16 -- a request with Expect:
// 100-continue gets one response, the final one, on the live server.
// Both retired templates used to send an interim 100 first (CPython's
// handle_expect_100 and Node's default checkContinue behaviour), so the
// pre-fix first response is a 100 and this test fails on it.
func TestBlue5RetiredExpectContinue(t *testing.T) {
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
	bigBody := strings.Repeat("x", 2000)
	cases := []struct{ name, raw string }{
		{"POST Expect CL0", "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n"},
		{"GET Expect", "GET / HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n"},
		{"POST Expect big body", "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 2000\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n" + bigBody},
	}
	for _, c := range cases {
		live := blue4LiveRaw(t, s, c.raw)
		blue3CompareResp(t, c.name+" (python)", live, blue3RetiredRaw(t, pyPort, c.raw))
		if nodePort != 0 {
			blue3CompareResp(t, c.name+" (node)", live, blue3RetiredRaw(t, nodePort, c.raw))
		}
	}
}

// TestBlue5RetiredChunkedBody: R17 -- a chunked request body must not
// produce a phantom second response on a closing connection, and must
// produce exactly the live pair (405 then 400) on a keep-alive one.
//
// The live server never drains the body: after a closing response the
// leftover bytes are discarded with the socket, and after a keep-alive
// response the next loop iteration parses them as a head and answers
// 400. So the fix is not "drain the body" -- that would drop the live
// 400 in the keep-alive case -- it is "do not answer a leftover parse
// after a closing response", which is what the Node template does now.
func TestBlue5RetiredChunkedBody(t *testing.T) {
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
	// Closing connection: exactly one response, the live one.
	closing := []struct{ name, raw string }{
		{"chunked POST /", "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n"},
		{"chunked POST /journal", "POST /journal HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n"},
		{"chunked GET /", "GET / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n"},
	}
	for _, c := range closing {
		live := []blue3Resp{blue4LiveRaw(t, s, c.raw)}
		blue5CompareAll(t, c.name+" (python)", live, blue5ReadAllResponses(t, pyPort, c.raw))
		if nodePort != 0 {
			blue5CompareAll(t, c.name+" (node)", live, blue5ReadAllResponses(t, nodePort, c.raw))
		}
	}
	// Keep-alive connection: the live pair is 405 then 400 -- the
	// leftover chunked terminator is parsed as the next head. A fix
	// that drained the body would answer only the 405 here and fail.
	kaRaw := "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
	liveKA := []blue3Resp{blue4LiveRaw(t, s, kaRaw), blue3LiveMalformed(t, s)}
	blue5CompareAll(t, "chunked POST / keep-alive (python)", liveKA, blue5ReadAllResponses(t, pyPort, kaRaw))
	if nodePort != 0 {
		blue5CompareAll(t, "chunked POST / keep-alive (node)", liveKA, blue5ReadAllResponses(t, nodePort, kaRaw))
	}
}

// TestBlue5ScrubCoversEverySecretName: S-new2 -- every name in
// sensitivePrefixes (not just the three tokens red round 5 probed) is
// gone from /proc/self/environ after stealthBoot, while the service
// still resolves the values from its snapshot. The C loader's table
// (tools/guard.c) carries the same nine names; it takes effect when the
// loader is rebuilt, and is checked by the standalone harness in
// adv-blue5/sim/, not by this Go test.
func TestBlue5ScrubCoversEverySecretName(t *testing.T) {
	// The nine names red round 5 found missing must be on the list; a
	// test that only iterated the list could not catch a removal.
	want := []string{"UUID", "UID", "TUUID", "PASSWORD", "PROXY_PASSWORD",
		"NOTIFY_CHAT", "TG_CHAT_ID", "UDP_MASK_KEY", "HY2_OBFS_PWD"}
	have := map[string]bool{}
	for _, n := range sensitivePrefixes {
		have[n] = true
	}
	for _, n := range want {
		if !have[n] {
			t.Errorf("sensitivePrefixes is missing %q", n)
		}
	}
	extra := make([]string, 0, len(sensitivePrefixes))
	for _, n := range sensitivePrefixes {
		extra = append(extra, n+"=BLUE5-MARK-"+n)
	}
	out, _ := hardenRunChild(t, "scrub-names", nil, extra, false, "")
	t.Logf("child output:\n%s", out)
	seen := map[string]bool{}
	seenLibc := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		// The libc lines are the real probe: the /proc lines read false
		// for a non-root child even without any scrub (the block is
		// unreadable once dumpable=0 -- see TestHardenChild), so on
		// their own they cannot tell "scrubbed" from "unreadable".
		if strings.HasPrefix(line, "CHILD scrub-names-libc ") {
			rest := strings.TrimPrefix(line, "CHILD scrub-names-libc ")
			kv := strings.SplitN(rest, " present=", 2)
			if len(kv) != 2 {
				continue
			}
			seenLibc[kv[0]] = true
			if kv[1] != "false" {
				t.Errorf("secret %q still present in the libc environ block after stealthBoot", kv[0])
			}
			continue
		}
		if !strings.HasPrefix(line, "CHILD scrub-names ") {
			continue
		}
		rest := strings.TrimPrefix(line, "CHILD scrub-names ")
		if strings.HasPrefix(rest, "getEnv ") {
			if !strings.Contains(rest, "UUID=true") ||
				!strings.Contains(rest, "NOTIFY_CHAT=true") ||
				!strings.Contains(rest, "UDP_MASK_KEY=true") {
				t.Errorf("service must still resolve scrubbed values from its snapshot: %s", rest)
			}
			continue
		}
		kv := strings.SplitN(rest, " present=", 2)
		if len(kv) != 2 {
			continue
		}
		seen[kv[0]] = true
		if kv[1] != "false" {
			t.Errorf("secret %q still present in /proc/self/environ after stealthBoot", kv[0])
		}
	}
	for _, n := range sensitivePrefixes {
		if !seen[n] {
			t.Errorf("no scrub-names line for %q in child output:\n%s", n, out)
		}
		if !seenLibc[n] {
			t.Errorf("no scrub-names-libc line for %q in child output:\n%s", n, out)
		}
	}
}

// TestBlue5RetiredTimeoutWiring: W-new15/W-new16 -- the timeout wiring
// is present in the rendered templates. The actual deadlines (60s first
// bytes, 15s head, 15s idle) are verified in the sim battery, where a
// real connection can be held open; a Go test cannot wait that long.
// These assertions only guard against the wiring being deleted.
//
// The Node list is the shim-owns-all-heads wiring: one connection loop
// owns every head, so there is no checkContinue listener, no
// _blue5CloseSent flag, no armHeadTimer and no keepAliveTimeout any more
// (the old shape's names, retired with llhttp). R16 still holds -- the
// template never emits a 100, there is no http.Server left to send one --
// and R17 lives in the loop, which ends the socket on a closing response
// instead of flagging it for a clientError handler that no longer exists.
func TestBlue5RetiredTimeoutWiring(t *testing.T) {
	s := &runtimeState{}
	py := s.buildRetiredServer("/tmp/x.py")
	for _, want := range []string{
		"def handle_expect_100",  // R16
		"settimeout(60.0)",       // W-new15 first-byte window
		"settimeout(15.0)",       // W-new15 head window
		"except socket.timeout:", // W-new15 silent close
		"settimeout(30.0)",       // W-new15 write window
	} {
		if !strings.Contains(py, want) {
			t.Errorf("retired python server is missing %q", want)
		}
	}
	js := s.buildRetiredServer("/tmp/x.js")
	for _, want := range []string{
		"handleConnection",    // one loop owns every head (R17/R18/W-new17)
		"parseHead",           // head classifier, first-byte rule lives here
		"60000",               // W-new15 first-byte window
		"arm(15000)",          // W-new15/W-new16 15s head + idle deadline
		"no 100 is ever sent", // R16
	} {
		if !strings.Contains(js, want) {
			t.Errorf("retired node server is missing %q", want)
		}
	}
}

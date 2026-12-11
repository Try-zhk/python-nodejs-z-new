//go:build linux

// Blue team round 6 tests (red-round6.md: R18, R19, W-new18).
//
// These sit next to adv_blue5_test.go and cover only what round 6 changed,
// so a failure here names the round-6 fix that broke. Live answers are
// driven through the real parser (readRequestHead + respond) with the same
// branches serveFrontend applies, so the retired servers are compared
// against what the live port actually sends.
package main

import (
	"os/exec"
	"strings"
	"testing"
)

// TestBlue6RetiredConnect: R19 -- CONNECT must be answered 405, like the
// live server. Node used to route CONNECT to the 'connect' event, which
// had no listener, so the socket closed with zero bytes. The pre-fix
// Node answer is "no response at all", and this test fails on it.
//
// The keep-alive cases also pin the second half of the fix: after a
// keep-alive 405 the connection must still serve the next request (live
// answers 405 then 200), which needs the socket handed back to the HTTP
// server with its pipelined bytes unshifted -- a plain write of the 405
// leaves the parser detached and the next request unanswered.
func TestBlue6RetiredConnect(t *testing.T) {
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
	closeRaw := "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nConnection: close\r\n\r\n"
	live := blue4LiveRaw(t, s, closeRaw)
	blue3CompareResp(t, "CONNECT close (python)", live, blue3RetiredRaw(t, pyPort, closeRaw))
	if nodePort != 0 {
		blue3CompareResp(t, "CONNECT close (node)", live, blue3RetiredRaw(t, nodePort, closeRaw))
	}
	// Keep-alive connection: one 405, connection stays open.
	kaRaw := "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
	liveKA := []blue3Resp{blue4LiveRaw(t, s, kaRaw)}
	blue5CompareAll(t, "CONNECT keep-alive (python)", liveKA, blue5ReadAllResponses(t, pyPort, kaRaw))
	if nodePort != 0 {
		blue5CompareAll(t, "CONNECT keep-alive (node)", liveKA, blue5ReadAllResponses(t, nodePort, kaRaw))
	}
	// Pipelined CONNECT then GET on one connection: live answers 405
	// then 200. The GET rides in the connect event's head buffer, so
	// this is the case that catches a fix that writes the 405 but
	// forgets to hand the socket (and its bytes) back to the parser.
	pipeRaw := kaRaw + "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
	livePipe := []blue3Resp{
		blue4LiveRaw(t, s, kaRaw),
		blue4LiveRaw(t, s, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"),
	}
	blue5CompareAll(t, "CONNECT then GET pipelined (python)", livePipe, blue5ReadAllResponses(t, pyPort, pipeRaw))
	if nodePort != 0 {
		blue5CompareAll(t, "CONNECT then GET pipelined (node)", livePipe, blue5ReadAllResponses(t, nodePort, pipeRaw))
	}
	// CONNECT with a path target, not an authority: same 405.
	pathRaw := "CONNECT / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
	livePath := blue4LiveRaw(t, s, pathRaw)
	blue3CompareResp(t, "CONNECT / close (python)", livePath, blue3RetiredRaw(t, pyPort, pathRaw))
	if nodePort != 0 {
		blue3CompareResp(t, "CONNECT / close (node)", livePath, blue3RetiredRaw(t, nodePort, pathRaw))
	}
}

// TestBlue6RetiredUnreadBody: R18 -- a keep-alive POST whose
// Content-Length body is never read leaves the body bytes as the next
// head. The live server peeks the next head's first byte and answers
// 400 at once when it is not A-Z, so the connection carries 405 then
// 400. The pre-fix Python template waited for a newline that never
// came and closed silently after the 15-second head deadline.
//
// The Node half of R18 was fixed by the shim-owns-all-heads rewrite,
// which teaches the Node template every head the way _peek_head does:
// the Node assertions below compare against the live pair, exactly like
// the Python ones. (Before the rewrite they pinned the known residual --
// exactly one response, no premature 400.)
func TestBlue6RetiredUnreadBody(t *testing.T) {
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
	// Body starting with a lowercase byte: live answers 405 then 400.
	helloRaw := "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello"
	liveHello := []blue3Resp{blue4LiveRaw(t, s, helloRaw), blue3LiveMalformed(t, s)}
	blue5CompareAll(t, "POST CL body hello keep-alive (python)", liveHello, blue5ReadAllResponses(t, pyPort, helloRaw))
	if nodePort != 0 {
		blue5CompareAll(t, "POST CL body hello keep-alive (node)", liveHello, blue5ReadAllResponses(t, nodePort, helloRaw))
	}
	// Body starting with an uppercase byte: live waits too (the first
	// byte passes the peek, the newline never comes), so exactly one
	// response on both templates within the read window.
	upperRaw := "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nHELLO"
	liveUpper := []blue3Resp{blue4LiveRaw(t, s, upperRaw)}
	blue5CompareAll(t, "POST CL body HELLO keep-alive (python)", liveUpper, blue5ReadAllResponses(t, pyPort, upperRaw))
	if nodePort != 0 {
		blue5CompareAll(t, "POST CL body HELLO keep-alive (node)", liveUpper, blue5ReadAllResponses(t, nodePort, upperRaw))
	}
	// Closing connection: the leftover body is discarded with the
	// socket on all three, exactly one 405.
	closeRaw := "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
	liveClose := blue4LiveRaw(t, s, closeRaw)
	blue3CompareResp(t, "POST CL body hello close (python)", liveClose, blue3RetiredRaw(t, pyPort, closeRaw))
	if nodePort != 0 {
		blue3CompareResp(t, "POST CL body hello close (node)", liveClose, blue3RetiredRaw(t, nodePort, closeRaw))
	}
	// Chunked keep-alive reference (R17, still live): the leftover
	// chunked terminator starts with '0', so the same first-byte rule
	// answers 400 at once on the Python side too.
	chunkRaw := "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
	liveChunk := []blue3Resp{blue4LiveRaw(t, s, chunkRaw), blue3LiveMalformed(t, s)}
	blue5CompareAll(t, "chunked POST / keep-alive (python)", liveChunk, blue5ReadAllResponses(t, pyPort, chunkRaw))
}

// TestBlue6RetiredContentLengthTransferEncoding: W-new18 -- a request
// carrying both Content-Length and Transfer-Encoding is refused by
// llhttp (HPE_INVALID_CONTENT_LENGTH) before the handler runs, where
// the live server ignores TE entirely and answers on the method gate.
// The shim now drops the TE header when a CL is present. The pre-fix
// Node answer is a 400, and this test fails on it.
func TestBlue6RetiredContentLengthTransferEncoding(t *testing.T) {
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
	cases := []struct{ name, raw string }{
		{"POST TE gzip + CL close", "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"},
		{"POST TE chunked + CL close", "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"},
		{"GET TE gzip + CL close", "GET / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"},
		// Control: TE without CL was already answered the live way.
		{"POST TE gzip no CL close", "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\nConnection: close\r\n\r\n"},
		{"GET TE gzip no CL close", "GET / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\nConnection: close\r\n\r\n"},
	}
	for _, c := range cases {
		live := blue4LiveRaw(t, s, c.raw)
		blue3CompareResp(t, c.name+" (python)", live, blue3RetiredRaw(t, pyPort, c.raw))
		if nodePort != 0 {
			blue3CompareResp(t, c.name+" (node)", live, blue3RetiredRaw(t, nodePort, c.raw))
		}
	}
}

// TestBlue6RetiredWiring: the round-6 wiring is present in the rendered
// templates. The actual behaviour is verified in the sim battery, where
// a real connection can be held open; these assertions only guard
// against the wiring being deleted.
//
// The Node list is the shim-owns-all-heads wiring: there is no 'connect'
// event, no emit('connection') re-attach and no unshift any more (the
// loop owns the socket from the first byte, so CONNECT is just a method
// and pipelined bytes never leave the loop), and TE is no longer stripped
// -- it is simply never validated or acted on, like live.
func TestBlue6RetiredWiring(t *testing.T) {
	s := &runtimeState{}
	py := s.buildRetiredServer("/tmp/x.py")
	for _, want := range []string{
		"badfirst", // R18 first-byte peek
		"return None, False, True",
	} {
		if !strings.Contains(py, want) {
			t.Errorf("retired python server is missing %q", want)
		}
	}
	js := s.buildRetiredServer("/tmp/x.js")
	for _, want := range []string{
		"handleConnection",  // R19: CONNECT goes through the loop, no 'connect' event
		"first-byte rule",   // R18 first-byte peek
		"Transfer-Encoding", // W-new18: TE is just a header, never validated
	} {
		if !strings.Contains(js, want) {
			t.Errorf("retired node server is missing %q", want)
		}
	}
}

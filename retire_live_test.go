// Live tests for the retired static servers (the Python in
// retired_python.go and the Node in retired_node.go). The Go side only writes
// the file; these tests extract it and run it with the system python3 (or
// node), the way a restarted container would. Skipped when the runtime is
// not available.
package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeRetiredServer(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "app.py")
	script := (&runtimeState{}).buildRetiredServer(p)
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatalf("write retired server: %v", err)
	}
	if out, err := exec.Command("python3", "-m", "py_compile", p).CombinedOutput(); err != nil {
		t.Fatalf("retired server does not compile: %v\n%s", err, out)
	}
	return p
}

func writeRetiredNodeServer(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "index.js")
	script := (&runtimeState{}).buildRetiredServer(p)
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatalf("write retired node server: %v", err)
	}
	if out, err := exec.Command("node", "--check", p).CombinedOutput(); err != nil {
		t.Fatalf("retired node server does not parse: %v\n%s", err, out)
	}
	return p
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free port: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// rawGet sends a literal request line (no URL normalisation) and returns the
// status line, so %2e%2e%2f traversals arrive exactly as written.
func rawGet(t *testing.T, port int, target string) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", target)
	raw, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if i := strings.Index(string(raw), "\r\n"); i >= 0 {
		return string(raw)[:i]
	}
	return string(raw)
}

func httpGet(t *testing.T, port int, target string) (int, []byte) {
	t.Helper()
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d%s", port, target))
	if err != nil {
		t.Fatalf("GET %s: %v", target, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, body
}

// httpDo sends one request with extra headers and returns status, headers
// and body, for the conditional/range tests. Redirects are not followed: a
// 301 is an answer to check, not a detour.
func httpDo(t *testing.T, port int, method, target string, headers map[string]string) (int, http.Header, []byte) {
	t.Helper()
	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", port, target), nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, target, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, body
}

// The retired server answers Range (206/416) and conditionals (304) on the
// baked pages, the way the live core does.
func TestRetiredFileRangeAndConditional(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	writeRetiredServer(t, dir)
	port := freePort(t)
	startRetired(t, dir, port)
	waitServing(t, port, 10*time.Second)

	code, hdr, full := httpDo(t, port, "GET", "/", nil)
	if code != 200 {
		t.Fatalf("GET / = %d", code)
	}
	n := len(full)
	etag := hdr.Get("ETag")
	lastMod := hdr.Get("Last-Modified")
	if etag == "" || lastMod == "" {
		t.Fatalf("plain 200 lacks ETag (%q) or Last-Modified (%q)", etag, lastMod)
	}
	if got := hdr.Get("Accept-Ranges"); got != "bytes" {
		t.Fatalf("plain 200 Accept-Ranges = %q, want bytes", got)
	}
	if got := hdr.Get("Server"); got != "nginx/1.24.0" {
		t.Fatalf("Server = %q, want nginx/1.24.0", got)
	}

	// Single range.
	code, hdr, part := httpDo(t, port, "GET", "/",
		map[string]string{"Range": "bytes=0-9"})
	if code != 206 {
		t.Fatalf("Range 0-9 = %d, want 206", code)
	}
	if got := hdr.Get("Content-Range"); got != fmt.Sprintf("bytes 0-9/%d", n) {
		t.Fatalf("Content-Range = %q", got)
	}
	if !bytes.Equal(part, full[:10]) {
		t.Fatalf("206 body is not the first 10 bytes")
	}

	// Suffix range.
	code, hdr, _ = httpDo(t, port, "GET", "/",
		map[string]string{"Range": "bytes=-10"})
	if code != 206 || hdr.Get("Content-Range") != fmt.Sprintf("bytes %d-%d/%d", n-10, n-1, n) {
		t.Fatalf("suffix Range = %d %q", code, hdr.Get("Content-Range"))
	}

	// Out of range: 416 + Content-Range: bytes */N.
	code, hdr, _ = httpDo(t, port, "GET", "/",
		map[string]string{"Range": fmt.Sprintf("bytes=%d-", n)})
	if code != 416 {
		t.Fatalf("past-end Range = %d, want 416", code)
	}
	if got := hdr.Get("Content-Range"); got != fmt.Sprintf("bytes */%d", n) {
		t.Fatalf("416 Content-Range = %q", got)
	}

	// Multi-range: whole file, 200.
	code, _, body := httpDo(t, port, "GET", "/",
		map[string]string{"Range": "bytes=0-9,20-29"})
	if code != 200 || !bytes.Equal(body, full) {
		t.Fatalf("multi-range = %d, want 200 with the whole file", code)
	}

	// HEAD with a range: 206 headers, no body.
	code, hdr, body = httpDo(t, port, "HEAD", "/",
		map[string]string{"Range": "bytes=0-9"})
	if code != 206 || len(body) != 0 || hdr.Get("Content-Length") != "10" {
		t.Fatalf("HEAD Range = %d len=%d Content-Length=%q", code, len(body), hdr.Get("Content-Length"))
	}

	// If-None-Match: hit 304, miss 200. The 304 carries no Content-Length.
	code, hdr, body = httpDo(t, port, "GET", "/",
		map[string]string{"If-None-Match": etag})
	if code != 304 || len(body) != 0 {
		t.Fatalf("matching INM = %d len=%d, want 304 empty", code, len(body))
	}
	if got := hdr.Get("Content-Length"); got != "" {
		t.Fatalf("304 Content-Length = %q, want none", got)
	}
	code, _, _ = httpDo(t, port, "GET", "/",
		map[string]string{"If-None-Match": `"deadbeef-1"`})
	if code != 200 {
		t.Fatalf("non-matching INM = %d, want 200", code)
	}

	// If-Modified-Since: equal 304, earlier 200.
	code, _, _ = httpDo(t, port, "GET", "/",
		map[string]string{"If-Modified-Since": lastMod})
	if code != 304 {
		t.Fatalf("IMS == Last-Modified = %d, want 304", code)
	}
	code, _, _ = httpDo(t, port, "GET", "/",
		map[string]string{"If-Modified-Since": "Thu, 01 Jan 1970 00:00:00 GMT"})
	if code != 200 {
		t.Fatalf("IMS 1970 = %d, want 200", code)
	}
}

// The retired server is the same site the live port served: Kestrel Studio,
// not the old Images gallery. No image routes, no API, no gallery language,
// and the same routes the live core answers.
func TestRetiredServesKestrelIdentity(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	writeRetiredServer(t, dir)
	port := freePort(t)
	startRetired(t, dir, port)
	waitServing(t, port, 10*time.Second)

	code, body := httpGet(t, port, "/")
	if code != 200 {
		t.Fatalf("GET / = %d, want 200", code)
	}
	if !strings.Contains(string(body), "Kestrel Studio") {
		t.Fatalf("landing page does not name Kestrel Studio")
	}
	for _, banned := range []string{"Thumbnails are generated", "/api/list", "sthttpd", "图片处理"} {
		if strings.Contains(string(body), banned) {
			t.Fatalf("landing page still carries the gallery identity: %q", banned)
		}
	}

	for _, path := range []string{"/journal", "/about", "/work", "/assets/app.css",
		"/favicon.svg", "/favicon.ico", "/apple-touch-icon.png", "/robots.txt", "/sitemap.xml"} {
		if code, _ := httpGet(t, port, path); code != 200 {
			t.Errorf("GET %s = %d, want 200", path, code)
		}
	}
	if code, body := httpGet(t, port, "/robots.txt"); code == 200 {
		if !strings.Contains(string(body), "Disallow:") || !strings.Contains(string(body), "Sitemap:") {
			t.Errorf("robots.txt = %q, want Disallow rules and a Sitemap line", body)
		}
	}
	if code, body := httpGet(t, port, "/sitemap.xml"); code == 200 {
		if !strings.Contains(string(body), "<urlset") || !strings.Contains(string(body), "/journal") {
			t.Errorf("sitemap.xml does not list the journal: %q", body)
		}
	}

	// The gallery's routes are gone.
	for _, path := range []string{"/api/list", "/img/img_0001.jpg", "/thumb/img_0001.jpg"} {
		if code, _ := httpGet(t, port, path); code != 404 {
			t.Errorf("GET %s = %d, want 404 (gallery route)", path, code)
		}
	}

	// Traversals stay 404.
	for _, target := range []string{"/%2e%2e%2fapp.py", "/..%2fapp.py"} {
		if got := rawGet(t, port, target); !strings.Contains(got, " 404 ") {
			t.Errorf("GET %s = %q, want 404", target, got)
		}
	}

	// /index.html redirects the way the live core does; other methods 405.
	code, hdr, _ := httpDo(t, port, "GET", "/index.html", nil)
	if code != 301 {
		t.Errorf("GET /index.html = %d, want 301", code)
	} else if want := fmt.Sprintf("http://127.0.0.1:%d/", port); hdr.Get("Location") != want {
		t.Errorf("Location = %q, want %q", hdr.Get("Location"), want)
	}
	code, hdr, _ = httpDo(t, port, "POST", "/", nil)
	if code != 405 || hdr.Get("Allow") != "GET, HEAD" {
		t.Errorf("POST / = %d Allow=%q, want 405 with Allow: GET, HEAD", code, hdr.Get("Allow"))
	}
}

// The Node retirement is a Node server, not Python in a .js file: it parses
// under node and serves the same Kestrel site.
func TestRetiredNodeServerRuns(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not available")
	}
	dir := t.TempDir()
	writeRetiredNodeServer(t, dir)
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

	code, body := httpGet(t, port, "/")
	if code != 200 {
		t.Fatalf("GET / = %d, want 200 (stderr: %s)", code, errBuf.String())
	}
	if !strings.Contains(string(body), "Kestrel Studio") {
		t.Fatalf("node landing page does not name Kestrel Studio")
	}
	if code, _ := httpGet(t, port, "/api/list"); code != 404 {
		t.Fatalf("GET /api/list = %d, want 404", code)
	}
	code, hdr, _ := httpDo(t, port, "GET", "/",
		map[string]string{"Range": "bytes=0-9"})
	if code != 206 {
		t.Fatalf("node Range 0-9 = %d, want 206", code)
	}
	if got := hdr.Get("Server"); got != "nginx/1.24.0" {
		t.Fatalf("node Server = %q, want nginx/1.24.0", got)
	}
}

// startRetired launches the server and waits until it answers or exits.
func startRetired(t *testing.T, dir string, port int) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("python3", "app.py", "--port", fmt.Sprint(port))
	cmd.Dir = dir
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start retired server: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	return cmd
}

func waitServing(t *testing.T, port int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("server on %d never started listening", port)
}

// waitHTTP200 polls for a real HTTP 200, not just a TCP accept: while the
// old process still holds the port, a TCP dial succeeds against ITS listener
// too, so a connect-only check would report "up" immediately.
func waitHTTP200(t *testing.T, port int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	client := &http.Client{Timeout: time.Second}
	for time.Now().Before(deadline) {
		resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/", port))
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == 200 {
				return
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("server on %d never answered HTTP 200", port)
}

func TestRetiredServesImmediatelyWhenFree(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	writeRetiredServer(t, dir)
	port := freePort(t)
	startRetired(t, dir, port)
	waitServing(t, port, 10*time.Second)
	if code, _ := httpGet(t, port, "/"); code != 200 {
		t.Fatalf("GET / = %d, want 200", code)
	}
}

// The probe must give up instead of hanging forever when the port never
// frees. This takes ~30 s by design; it runs once.
func TestRetiredPortProbeTimeout(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	writeRetiredServer(t, dir)
	port := freePort(t)
	holder, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("hold port: %v", err)
	}
	defer holder.Close()

	cmd := exec.Command("python3", "app.py", "--port", fmt.Sprint(port))
	cmd.Dir = dir
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatalf("server exited 0 with the port held")
		}
		if !strings.Contains(errBuf.String(), "still in use after 30s") {
			t.Fatalf("stderr missing the timeout message: %q", errBuf.String())
		}
		t.Logf("exited as expected: %v (stderr: %q)", err, strings.TrimSpace(errBuf.String()))
	case <-time.After(60 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("server still running 60 s after start with the port held")
	}
}

// The probe must still wait when the old process exits a few seconds in:
// hold the port, release it after 4 s, and the server must come up.
func TestRetiredPortProbeWaitsThenServes(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	writeRetiredServer(t, dir)
	port := freePort(t)
	holder, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("hold port: %v", err)
	}
	go func() {
		time.Sleep(4 * time.Second)
		_ = holder.Close()
	}()
	start := time.Now()
	startRetired(t, dir, port)
	waitHTTP200(t, port, 20*time.Second)
	if waited := time.Since(start); waited < 3*time.Second {
		t.Fatalf("server came up after %v, it cannot have waited for the holder", waited)
	}
	if code, _ := httpGet(t, port, "/"); code != 200 {
		t.Fatalf("GET / = %d, want 200", code)
	}
}

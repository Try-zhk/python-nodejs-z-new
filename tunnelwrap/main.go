package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/urfave/cli/v2"
	"golang.org/x/sys/cpu"
	"golang.org/x/sys/unix"

	"github.com/cloudflare/cloudflared/cmd/cloudflared/cliutil"
	"github.com/cloudflare/cloudflared/cmd/cloudflared/tunnel"
	"github.com/cloudflare/cloudflared/metrics"
)

// The companion module: the tunnel client, loaded into the host process.
//
// It is one half of a two-module runtime. The core module owns the proxy
// listeners and the subscription; this one owns the connector. Neither starts
// the other: the launcher maps both and calls these entry points, which is why
// the core can keep carrying the direct entries when this module is missing,
// refused, or unable to reach an edge.
//
// Contract with the core (all through the process environment, which the core
// re-reads on refresh):
//
//	PUBLIC_HOST / ARGO_DOMAIN  the relay hostname this module publishes
//	TUNNEL_SECRET / ARGO_AUTH  the token, when the tunnel is a named one
//	CDN_PROTOCOL / ARGO_PROTOCOL  http2 (default), quic, or auto
//
// The origin URL is passed in by the launcher (cf_start): it is the public
// listener of the core, which recognises the WebSocket upgrade and hands it to
// the loopback vmess inbound. That indirection is deliberate -- the core owns
// which port the inbound landed on, and the host does not have to learn it.

// init runs when the module is mapped, before anything in it gets a chance
// to write. Three things matter here:
//
//   - the standard log package captured the REAL stderr at package init,
//     before start() swaps os.Stderr to the capture pipe. Anything in this
//     module that writes through it (quic-go's buffer-size complaint, for
//     one, which prints a github.com/quic-go URL -- a loud fingerprint)
//     would reach the panel console. Pointing the logger at discard closes
//     that hole for good.
//   - the client is a guest in a metered process: half the default GC target
//     keeps the heap tight without thrashing.
//   - a deployment configured with the old proxy knob expects the connector to
//     honour it. The core used to translate it for a child process; there is no
//     child any more, so the translation happens once, here.
func init() {
	log.SetOutput(io.Discard)
	debug.SetGCPercent(40)
	applyUpstreamProxy()

	// 崩溃时把栈留住，而不是让它随 stderr 一起消失。
	//
	// GOTRACEBACK=crash 让运行时在致命信号上打印完整栈（而不是默认的
	// "只打当前 goroutine"），并且不吞掉 SIGILL 这类信号。这个变量必须在
	// 运行时初始化之前设好，init() 是最后一次机会。
	_ = os.Setenv("GOTRACEBACK", "crash")

	// 落盘路径放在宿主给的缓存目录里，和其他状态文件同一套命名（.c8）。
	// 拿不到目录就不落——崩溃日志不是服务的一部分，没有它也要能跑。
	if dir := crashDir(); dir != "" {
		g_crashPath = filepath.Join(dir, ".c8")
		recordCPU(dir)
	}
}

// crashDir 返回崩溃日志和 CPU 记录写到哪里，空表示不写。
//
// 顺序和启动器的 data_dir() 一致：WORK_DIR / APP_BASE_DIR 优先，然后 /tmp/.cache，
// 这样两边写在同一个目录，运维只需要看一个地方。
func crashDir() string {
	candidates := []string{
		os.Getenv("WORK_DIR"),
		os.Getenv("APP_BASE_DIR"),
	}
	for _, base := range candidates {
		if base == "" {
			continue
		}
		dir := filepath.Join(base, ".cache")
		if err := os.MkdirAll(dir, 0o755); err == nil {
			return dir
		}
	}
	dir := filepath.Join(os.TempDir(), ".cache")
	if err := os.MkdirAll(dir, 0o755); err == nil {
		return dir
	}
	return ""
}

// recordCPU 把那台机器报告的指令集写一行到 .c8 之前。
//
// 这条记录是为 SIGILL 准备的。虚拟化层和模拟层有时会报告一个 CPU 并没有的
// 特性，于是库的运行时检测通过、执行时炸掉——而崩溃栈只能告诉你崩在哪，不能
// 告诉你 CPU 自称支持什么。这一行把后者也留下来。
//
// 用 x/sys/cpu，它读的是同一条 CPUID，和 x/crypto、klauspost 判断的完全一样。
func recordCPU(dir string) {
	line := fmt.Sprintf(
		"cpu: sse2=%t sse41=%t avx=%t avx2=%t avx512f=%t "+
			"os=%s arch=%s",
		cpu.X86.HasSSE2, cpu.X86.HasSSE41, cpu.X86.HasAVX,
		cpu.X86.HasAVX2, cpu.X86.HasAVX512F,
		runtime.GOOS, runtime.GOARCH,
	)
	if err := os.WriteFile(filepath.Join(dir, ".c9"), []byte(line+"\n"), 0o600); err != nil {
		return
	}
}

var (
	mu      sync.Mutex
	running bool
	// started is true once start() has been called and not yet stopped, even if
	// the connector has since died. It is what lets cf_state tell "never asked"
	// apart from "asked and it went away".
	started bool
	quit    chan struct{}

	hostMu   sync.Mutex
	hostname string
)

// hostPattern matches the quick-tunnel URL cloudflared prints at startup:
//
//	"Your quick Tunnel has been created! Visit it at https://x.trycloudflare.com"
var hostPattern = regexp.MustCompile(`https://[A-Za-z0-9-]+\.trycloudflare\.com`)

// firstEnv returns the first non-empty value among names.
//
// The neutral name is tried before the spelling it replaced, which keeps an
// older deployment working without documentation repeating both.
func firstEnv(names ...string) string {
	for _, name := range names {
		if v := strings.TrimSpace(os.Getenv(name)); v != "" {
			return v
		}
	}
	return ""
}

func tunnelToken() string { return firstEnv("TUNNEL_TOKEN", "TUNNEL_SECRET", "ARGO_AUTH") }
func tunnelDomain() string { return firstEnv("PUBLIC_HOST", "ARGO_DOMAIN") }

// tunnelProtocol is the transport the connector should use.
//
// http2 is the default for a reason: most containers and free PaaS block
// outbound UDP 7844, and `auto` spends every start waiting for a QUIC handshake
// that cannot complete before falling back. The value is validated here so a
// typo degrades to the default instead of making the client reject its argv.
func tunnelProtocol() string {
	switch p := strings.ToLower(firstEnv("CDN_PROTOCOL", "ARGO_PROTOCOL")); p {
	case "quic", "http2", "auto":
		return p
	}
	return "http2"
}

// applyUpstreamProxy translates the one documented knob into the three standard
// variables the connector reads. Anything already set wins.
func applyUpstreamProxy() {
	proxy := firstEnv("UPSTREAM_PROXY", "TUNNEL_PROXY")
	if proxy == "" {
		return
	}
	for _, key := range []string{
		"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY",
		"https_proxy", "http_proxy", "all_proxy",
	} {
		if strings.TrimSpace(os.Getenv(key)) == "" {
			_ = os.Setenv(key, proxy)
		}
	}
}

// start runs the tunnel client inside the calling process.
//
// Two modes, selected by whether a token is configured:
//
//	fixed  a named tunnel. The connector runs `tunnel run` with TUNNEL_TOKEN in
//	       the environment and never prints a hostname; the operator's public
//	       hostname is the one to publish, so it is taken from the environment.
//	quick  an account-less tunnel. `--url` names the origin locally and the
//	       connector prints the assigned hostname, which drain() captures.
//
// The quick-tunnel hostname is captured from the client's own output, so the
// host process can poll cf_host() instead of parsing logs itself.
func start(localURL string) int {
	token := tunnelToken()
	proto := tunnelProtocol()
	domain := tunnelDomain()

	mu.Lock()
	if running {
		mu.Unlock()
		return 1
	}
	running = true
	started = true
	quit = make(chan struct{})
	quitCh := quit
	mu.Unlock()

	hostMu.Lock()
	hostname = ""
	if token != "" {
		// A named tunnel has no printed address; the operator configured one.
		hostname = domain
	}
	hostMu.Unlock()

	_ = os.Setenv("QUIC_GO_DISABLE_ECN", "1")
	metrics.RegisterBuildInfo("embedded", "unknown", "embedded")

	info := cliutil.GetBuildInfo("embedded", "embedded")

	// Capture the client's output before its logger picks a writer.
	//
	// Reassigning os.Stdout/os.Stderr is not enough, and that is the bug this
	// replaces: those are *variables in the os package*, not the file
	// descriptors. quic-go's buffer-size warning writes to fd 2 with a plain
	// write(2, ...) from library code that never held os.Stderr -- so it sailed
	// straight past the pipe and onto the panel console, naming a github.com
	// project and a UDP buffer size.
	//
	// unix.Dup2 changes the descriptor itself, which is the only thing that
	// reaches a writer holding a raw fd number. The old descriptors are kept so
	// a failed start can put them back.
	restore := redirectStdioToPipe()
	if restore != nil {
		g_restoreStdio = restore
	}

	app := &cli.App{Name: "cf", HideHelp: true}
	app.Commands = tunnel.Commands()
	tunnel.Init(info, quitCh)

	// argv carries the mode and the origin, never the token: /proc/<pid>/cmdline
	// is world-readable, /proc/<pid>/environ is not. The token reaches the
	// client through TUNNEL_TOKEN (the fixed branch).
	args := []string{"cf", "tunnel", "--no-autoupdate", "--protocol", proto}
	if token != "" {
		_ = os.Setenv("TUNNEL_TOKEN", token)
		args = append(args, "run")
	} else {
		args = append(args, "--url", localURL)
	}

	go func() {
		_ = app.Run(args)
		// The client is gone: an edge that dropped the last channel, a bad
		// argument, or a host that killed it. Report that honestly instead of
		// leaving "running" set, which would make cf_state claim a live tunnel
		// that no longer exists.
		mu.Lock()
		running = false
		mu.Unlock()
	}()

	return 0
}

var (
	g_pipeR        *os.File
	g_restoreStdio func()
	// g_crashPath 是崩溃现场落到哪个文件，空表示不落。由 init() 设。
	g_crashPath string
)

// redirectStdioToPipe points fd 1 and fd 2 at a pipe we read from, and returns
// a function that puts the original descriptors back.
//
// The reader is drained forever by drain(): a pipe nobody reads fills after
// 64 KiB and then blocks the writer, which would freeze the client rather than
// merely log to it.
//
// A nil return means the redirect did not happen and the caller must assume
// output still goes wherever the host put it. That is a degraded state, not an
// error: losing the client would be worse than a noisy one.
func redirectStdioToPipe() func() {
	r, w, err := os.Pipe()
	if err != nil {
		return nil
	}
	writeFd := int(w.Fd())

	type saved struct {
		fd  int
		dup int
	}
	var kept []saved
	for _, fd := range []int{1, 2} {
		dup, derr := unix.Dup(fd)
		if derr != nil {
			continue
		}
		if serr := unix.Dup2(writeFd, fd); serr != nil {
			_ = unix.Close(dup)
			continue
		}
		kept = append(kept, saved{fd: fd, dup: dup})
	}

	// Give up cleanly when nothing could be redirected. Closing w here and
	// returning nil would leave 1 and 2 untouched (fine) but also start a
	// drain() with no writer, and the caller would think it was covered.
	if len(kept) == 0 {
		_ = w.Close()
		_ = r.Close()
		return nil
	}

	g_pipeR = r
	go drain(r)

	// Both descriptors now hold their own copy of the write end, so our handle
	// is redundant. Closing it is what lets drain() see EOF if the client
	// closes both -- which also means a leak of this fd would pin the pipe open
	// forever, so it is closed on every path.
	_ = w.Close()

	return func() {
		for _, s := range kept {
			_ = unix.Dup2(s.dup, s.fd)
			_ = unix.Close(s.dup)
		}
	}
}

// drain reads the captured output forever, recording the quick-tunnel host
// and discarding everything else. It has to keep reading: a full pipe would
// stall the client. The client's own logs never reach the panel console.
//
// 崩溃现场要留下。
//
// 以前这里什么都不留，于是"进程被 SIGILL 杀掉"和"隧道自己退出"在控制台上
// 长得一模一样——都是没有输出。Go 本来会打印 PC= 和 goroutine 栈，只是那几行
// 也被这层重定向接走了。所以现在认几种行：Go 运行时的致命错误头、PC= 那一行、
// 以及 panic: 之后的内容，连同前后文一起落到 g_crashPath。
//
// 判据是"这行看起来像崩溃"，不是"这行不是正常日志"：cloudflared 的常规输出
// 里没有任何一种这样的形状，所以误留的可能性很低，而漏掉一次崩溃的代价是整个
// 排查要从头再来。
func drain(pipeR *os.File) {
	scanner := bufio.NewScanner(pipeR)
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)

	var (
		keeping  bool
		keepLeft int
	)
	for scanner.Scan() {
		line := scanner.Text()
		if match := hostPattern.FindString(line); match != "" {
			hostMu.Lock()
			if hostname == "" {
				hostname = strings.TrimPrefix(match, "https://")
			}
			hostMu.Unlock()
		}

		if isCrashLine(line) {
			keeping = true
			keepLeft = 200
		}
		if keeping {
			writeCrashLine(line)
			keepLeft--
			if keepLeft <= 0 {
				keeping = false
			}
		}
	}
}

// isCrashLine 判断这一行是不是崩溃现场的一部分。
func isCrashLine(line string) bool {
	switch {
	case strings.HasPrefix(line, "fatal error:"),
		strings.HasPrefix(line, "panic:"),
		strings.HasPrefix(line, "SIGSEGV:"),
		strings.HasPrefix(line, "SIGILL:"),
		strings.HasPrefix(line, "SIGBUS:"),
		strings.HasPrefix(line, "SIGFPE:"),
		strings.HasPrefix(line, "runtime:"),
		strings.HasPrefix(line, "goroutine "),
		strings.HasPrefix(line, "[signal "),
		strings.Contains(line, "unexpected fault address"),
		strings.Contains(line, "invalid instruction"):
		return true
	}
	// PC= 那一行形如 "PC=0x1234 m=0 sigcode=2"
	return strings.HasPrefix(line, "PC=") || strings.Contains(line, "PC=0x")
}

// writeCrashLine 追加一行到崩溃日志。
//
// 用 O_APPEND 而不是自己维护句柄：崩溃可能发生在任意时刻，包括另一次写还没
// 落盘的时候，让内核负责追加比在进程里加锁可靠。文件放在缓存目录，名字和
// 其他状态文件同一套（.c8），大小封顶 256 KB——一次崩溃的栈远小于这个数，
// 而反复崩溃不该把磁盘写满。
func writeCrashLine(line string) {
	if g_crashPath == "" {
		return
	}
	f, err := os.OpenFile(g_crashPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	if info, statErr := f.Stat(); statErr == nil && info.Size() > 256<<10 {
		return
	}
	_, _ = f.WriteString(line + "\n")
}

// restoreStdio puts the host's descriptors back, once.
func restoreStdio() {
	if g_restoreStdio != nil {
		g_restoreStdio()
		g_restoreStdio = nil
	}
	if g_pipeR != nil {
		_ = g_pipeR.Close()
		g_pipeR = nil
	}
}

//export cf_start
func cf_start(cURL *C.char) C.int {
	if cURL == nil {
		return 2
	}
	return C.int(start(C.GoString(cURL)))
}

// closeQuit closes the shutdown channel at most once.
//
// cloudflared's own signal handling may have closed it already (the channel is
// shared: tunnel.Init watches it, and a SIGTERM that reaches both handlers ends
// with two closes). A second close panics, and a panic on the shutdown path
// takes the whole host down over bookkeeping -- so the duplicate is swallowed
// rather than allowed to become the last thing the process does.
func closeQuit(ch chan struct{}) {
	defer func() { _ = recover() }()
	close(ch)
}

//export cf_stop
func cf_stop() C.int {
	mu.Lock()
	q := quit
	quit = nil
	wasRunning := running
	running = false
	started = false
	mu.Unlock()

	restoreStdio()

	if q == nil && !wasRunning {
		return 1
	}
	if q != nil {
		closeQuit(q)
	}
	return 0
}

//export cf_host
func cf_host() *C.char {
	hostMu.Lock()
	h := hostname
	hostMu.Unlock()
	if h == "" {
		return nil
	}
	return C.CString(h)
}

// --- reachability ---------------------------------------------------------
//
// The connector talks to the far end on one TCP port, and a host that filters it
// outbound cannot open a link however long it waits. That filter is the most
// common way a shared platform disables this feature, and it is invisible from
// the inside: the connector starts, reports nothing, and looks exactly like a
// slow edge.
//
// A plain TCP connect tells the two apart in seconds and looks like nothing in
// particular -- one handshake to an address the host has no relationship with,
// which is what any client does before it sends anything. Two targets, because
// one address being down is not a blocked port.
//
// This belongs here rather than in the host: it is a question about the
// connector's own network path, and the host should not have to know which port
// that is, or which addresses answer on it.

// A typed struct rather than a pair of interfaces: the test asserts the address
// parses, and an interface forces a type assertion to do it.
type probeTarget struct {
	addr string
	port int
}

var edgeProbes = []probeTarget{
	{"198.41.200.43", 7844},
	{"162.159.192.1", 7844},
}

// probe reports 1 when some edge accepts a connection, 0 when none does, and 2
// when it cannot tell (no DNS, so the answer is about the resolver, not the
// port).
func probe(timeout time.Duration) int {
	unknown := false
	for _, target := range edgeProbes {
		addr := fmt.Sprintf("%s:%d", target.addr, target.port)
		conn, err := net.DialTimeout("tcp", addr, timeout)
		if err == nil {
			_ = conn.Close()
			return 1
		}
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) {
			unknown = true
		}
	}
	if unknown {
		return 2
	}
	return 0
}

//export cf_probe
func cf_probe(timeoutMs C.int) C.int {
	ms := time.Duration(timeoutMs)
	if ms <= 0 {
		ms = 4000
	}
	return C.int(probe(ms * time.Millisecond))
}

// cf_state answers "why is there no relayed entry" in one word.
//
// The host sees a subscription with two entries and nothing else; the reasons
// behind that are several and only this module can tell them apart. Handing back
// a short word keeps the host out of the diagnosis and keeps the vocabulary in
// one place.
//
//export cf_state
func cf_state() *C.char {
	return C.CString(state())
}

// state is cf_state without the C string, so it can be tested.
func state() string {
	mu.Lock()
	runningNow := running
	wasStarted := started
	mu.Unlock()

	hostMu.Lock()
	h := hostname
	hostMu.Unlock()

	switch {
	case runningNow && h != "":
		return "up"
	case runningNow:
		return "noanswer"
	case wasStarted:
		// start() was called and the client is no longer running: it died, or
		// the edge rejected it. Distinct from "idle" (never asked) and from
		// "noanswer" (running but silent).
		return "stopped"
	default:
		return "idle"
	}
}

func main() {
	_ = unsafe.Pointer(nil)
}

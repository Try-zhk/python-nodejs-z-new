package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// Access log
//
// A static site without an access log is unusual in a way that is easy to
// check: `ls -la /var/log/nginx/` on a real server shows access.log and
// error.log with recent mtimes and non-trivial sizes. A container whose web
// directory has no log at all, and whose process holds no log fd, is a service
// that was not deployed the way the page claims.
//
// So this writes one, in nginx's combined format, to a file in the runtime
// directory. Three properties matter more than the content:
//
//   - it is opened lazily, on the first request, not at boot: a log file
//     created at the exact moment the container started dates the deployment;
//   - it is bounded: nginx rotates, and a file that grows without limit is its
//     own signal (and a way to fill a small disk);
//   - it is flushed per line, so `tail -f` behaves the way it does on a real
//     server.
//
// Nothing in a line identifies this process: the format is the stock one, and
// the fields are the ones a visitor already produced.
// ---------------------------------------------------------------------------

const (
	accessLogName  = "access.log"
	accessLogLimit = 4 << 20 // rotate at 4 MiB, like a small default
)

type accessLog struct {
	mu   sync.Mutex
	file *os.File
	size int64
	dir  string
	off  bool
}

func newAccessLog(dir string) *accessLog {
	return &accessLog{dir: dir}
}

// open returns the log file, creating it if needed.
//
// Caller holds a.mu.
func (a *accessLog) openLocked() error {
	if a.off || a.dir == "" {
		return os.ErrInvalid
	}
	if a.file != nil {
		return nil
	}
	path := filepath.Join(a.dir, accessLogName)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		// A read-only runtime directory is not a reason to break the site;
		// the log is a prop, and a site that serves without one is better
		// than a site that 500s.
		a.off = true
		return err
	}
	st, err := f.Stat()
	if err == nil {
		a.size = st.Size()
	}
	a.file = f
	return nil
}

// Write appends one line in nginx's combined format.
//
//	$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent
//	"$http_referer" "$http_user_agent"
//
// remote_user is always "-" because the site has no authentication, which is
// what a static site's log looks like.
func (a *accessLog) Write(remote, method, target, proto string, status, size int, referer, ua string) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.openLocked(); err != nil {
		return
	}

	if a.size > accessLogLimit {
		a.rotateLocked()
	}

	line := fmt.Sprintf("%s - - [%s] \"%s %s %s\" %d %d \"%s\" \"%s\"\n",
		remote,
		time.Now().Format("02/Jan/2006:15:04:05 -0700"),
		escapeLog(method), escapeLog(target), escapeLog(proto),
		status, size,
		dashIfEmpty(escapeLog(referer)), dashIfEmpty(escapeLog(ua)))

	n, err := a.file.WriteString(line)
	if err == nil {
		a.size += int64(n)
	}
}

// rotateLocked renames the current file and starts a new one, which is what
// logrotate's default `create` mode leaves behind.
//
// Caller holds a.mu.
func (a *accessLog) rotateLocked() {
	if a.file == nil {
		return
	}
	_ = a.file.Close()
	a.file = nil

	path := filepath.Join(a.dir, accessLogName)
	rotated := filepath.Join(a.dir, accessLogName+".1")
	_ = os.Remove(rotated)
	if err := os.Rename(path, rotated); err != nil {
		a.off = true
		return
	}
	a.size = 0
	_ = a.openLocked()
}

// Close releases the file on shutdown.
func (a *accessLog) Close() {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.file != nil {
		_ = a.file.Close()
		a.file = nil
	}
}

// dashIfEmpty is nginx's "-" for a field the client did not send. It applies
// only to the referer and user-agent slots; a request field is never replaced.
func dashIfEmpty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// escapeLog makes a field safe for the quoted part of a log line.
//
// nginx escapes the same set; a raw newline in a request line would otherwise
// split the entry in two, which is how log injection shows up. An empty field
// becomes "-" only for the referer/user-agent slots, which the caller handles;
// a request field is escaped but never replaced, because "-" in the request
// slot would be a different value than what arrived.
func escapeLog(s string) string {
	if s == "" {
		return ""
	}
	if !strings.ContainsAny(s, "\"\\\x00\n\r\t") {
		return s
	}
	var b strings.Builder
	for _, c := range s {
		switch c {
		case '"', '\\':
			b.WriteByte('\\')
			b.WriteRune(c)
		case '\n':
			b.WriteString(`\x0a`)
		case '\r':
			b.WriteString(`\x0d`)
		case '\t':
			b.WriteString(`\x09`)
		case 0:
			b.WriteString(`\x00`)
		default:
			b.WriteRune(c)
		}
	}
	return b.String()
}

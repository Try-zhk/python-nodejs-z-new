package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// retireLauncher rewrites the file that started the process, and has to leave
// nothing of the original behind. Three things are checked, because each one
// was found in a real deployment:

func TestRetireReplacesTheFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "app.py")
	original := "#!/usr/bin/env python3\nMODULE_KEY = ''\nTUNNEL_SECRET = ''\n"
	if err := os.WriteFile(target, []byte(original), 0o755); err != nil {
		t.Fatalf("seed: %v", err)
	}

	retireLauncher(target)

	body, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if !strings.Contains(string(body), retiredMarker) {
		t.Fatalf("the file was not replaced with a retired server")
	}
	if !strings.Contains(string(body), "Kestrel Studio") {
		t.Fatalf("the replacement does not serve the Kestrel site")
	}
	for _, banned := range []string{"Thumbnails are generated on first request", "/api/list", "sthttpd", "图片处理", "retired-site-v1", "baked", "retired"} {
		if strings.Contains(string(body), banned) {
			t.Fatalf("the replacement still carries the gallery identity: %q", banned)
		}
	}
	if strings.Contains(string(body), "MODULE_KEY") {
		t.Fatalf("the replacement still carries the launcher's names")
	}
}

// Retirement also removes the orphan image directories: the live site never
// served them, and the retired server serves the studio site, not a gallery.
func TestRetireRemovesOrphanImageDirs(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "app.py")
	if err := os.WriteFile(target, []byte("#!/usr/bin/env python3\n"), 0o755); err != nil {
		t.Fatalf("seed: %v", err)
	}
	for _, d := range []string{"images", "thumbs"} {
		p := filepath.Join(dir, d, "img_0001.jpg")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(p, []byte("fake"), 0o644); err != nil {
			t.Fatalf("seed image: %v", err)
		}
	}

	retireLauncher(target)

	for _, d := range []string{"images", "thumbs"} {
		if _, err := os.Stat(filepath.Join(dir, d)); !os.IsNotExist(err) {
			t.Fatalf("%s survived the rewrite", d)
		}
	}
}

// Python writes the bytecode cache when a module is imported, not when it is
// run. A deployment that starts with `python3 -c "import app"`, or under a
// debugger, leaves one behind -- and it holds the same source in a form
// `strings` reads. Replacing app.py without removing it replaces nothing.
func TestRetireRemovesTheBytecodeCache(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "app.py")
	if err := os.WriteFile(target, []byte("#!/usr/bin/env python3\n"), 0o755); err != nil {
		t.Fatalf("seed: %v", err)
	}

	cache := filepath.Join(dir, "__pycache__")
	if err := os.MkdirAll(cache, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	pyc := filepath.Join(cache, "app.cpython-314.pyc")
	if err := os.WriteFile(pyc, []byte("MODULE_KEY TUNNEL_SECRET"), 0o644); err != nil {
		t.Fatalf("seed pyc: %v", err)
	}

	retireLauncher(target)

	if _, err := os.Stat(cache); !os.IsNotExist(err) {
		t.Fatalf("__pycache__ survived the rewrite")
	}
	if _, err := os.Stat(pyc); !os.IsNotExist(err) {
		t.Fatalf("the .pyc survived the rewrite")
	}
}

// A file whose mtime is later than the process start says it was rewritten
// while the service was running. The rewrite is exactly that, so the timestamp
// has to move back into the set of files that shipped with the image.
func TestRetireBackdatesTheFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "app.py")
	if err := os.WriteFile(target, []byte("#!/usr/bin/env python3\n"), 0o755); err != nil {
		t.Fatalf("seed: %v", err)
	}
	// Start from "now", which is what the deployment's copy looks like.
	now := time.Now()
	if err := os.Chtimes(target, now, now); err != nil {
		t.Fatalf("utime: %v", err)
	}

	retireLauncher(target)

	info, err := os.Stat(target)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	age := time.Since(info.ModTime())
	if age < 48*time.Hour {
		t.Fatalf("mtime is %.1f hours old, want more than 48", age.Hours())
	}
	// Randomised, not the old fixed 72h: a file dated exactly now-72h on
	// every deployment is a cross-deployment fingerprint.
	if age > 130*time.Hour {
		t.Fatalf("mtime is %.1f hours old, want less than 130", age.Hours())
	}
	// Whole seconds: the old code kept the rewrite instant's nanosecond
	// fraction in the mtime.
	if info.ModTime().Nanosecond() != 0 {
		t.Fatalf("mtime carries nanoseconds: %v", info.ModTime())
	}
}

// Retirement also cleans the runtime state: the access log (live file and
// rotated one) and the empty .tmp/ directory go, and the sealed state files
// are backdated to the same instant as the server file instead of showing
// state created days after it. The state files themselves stay: they are
// the running process's identity.
func TestRetireCleansRuntimeState(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "app.py")
	if err := os.WriteFile(target, []byte("#!/usr/bin/env python3\n"), 0o755); err != nil {
		t.Fatalf("seed: %v", err)
	}
	stateDir := filepath.Join(dir, ".local", "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("mkdir state: %v", err)
	}
	now := time.Now()
	for _, name := range []string{"access.log", "access.log.1", ".c1", ".c5"} {
		if err := os.WriteFile(filepath.Join(stateDir, name), []byte("x"), 0o600); err != nil {
			t.Fatalf("seed %s: %v", name, err)
		}
		if err := os.Chtimes(filepath.Join(stateDir, name), now, now); err != nil {
			t.Fatalf("utime %s: %v", name, err)
		}
	}
	tmpDir := filepath.Join(dir, ".tmp")
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		t.Fatalf("mkdir .tmp: %v", err)
	}

	oldDir, oldLog := app.runtimeDir, app.accessLog
	app.runtimeDir = stateDir
	app.accessLog = newAccessLog(stateDir)
	defer func() {
		app.runtimeDir, app.accessLog = oldDir, oldLog
	}()

	retireLauncher(target)

	for _, name := range []string{"access.log", "access.log.1"} {
		if _, err := os.Stat(filepath.Join(stateDir, name)); !os.IsNotExist(err) {
			t.Fatalf("%s survived the rewrite", name)
		}
	}
	if _, err := os.Stat(tmpDir); !os.IsNotExist(err) {
		t.Fatalf(".tmp survived the rewrite")
	}
	for _, name := range []string{".c1", ".c5"} {
		info, err := os.Stat(filepath.Join(stateDir, name))
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		age := time.Since(info.ModTime())
		if age < 48*time.Hour || age > 130*time.Hour {
			t.Fatalf("%s mtime is %.1f hours old, want 48..130", name, age.Hours())
		}
		if info.ModTime().Nanosecond() != 0 {
			t.Fatalf("%s mtime carries nanoseconds: %v", name, info.ModTime())
		}
	}
}

// A second start finds the replacement already in place. It must not rewrite
// again -- the rewrite is not free, and a file that changes on every boot is
// its own signal.
func TestRetireIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "app.py")
	if err := os.WriteFile(target, []byte("#!/usr/bin/env python3\n"), 0o755); err != nil {
		t.Fatalf("seed: %v", err)
	}

	retireLauncher(target)
	first, err := os.Stat(target)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}

	time.Sleep(20 * time.Millisecond)
	retireLauncher(target)
	second, err := os.Stat(target)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}

	if !first.ModTime().Equal(second.ModTime()) {
		t.Fatalf("the second call rewrote the file")
	}
}

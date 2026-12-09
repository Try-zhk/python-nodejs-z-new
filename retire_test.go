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
	if !strings.Contains(string(body), "Thumbnails are generated on first request") {
		t.Fatalf("the file was not replaced")
	}
	if strings.Contains(string(body), "MODULE_KEY") {
		t.Fatalf("the replacement still carries the launcher's names")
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

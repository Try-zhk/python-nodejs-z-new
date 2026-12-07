package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// --- the seal itself -----------------------------------------------------

func TestSealRoundTrip(t *testing.T) {
	plain := []byte("-----BEGIN EC PRIVATE KEY-----\nsecret\n")
	sealed, err := sealState(plain)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if !strings.HasPrefix(string(sealed), stateSealPrefix) {
		t.Fatalf("sealed blob does not carry the prefix: %q", sealed[:16])
	}
	if strings.Contains(string(sealed), "PRIVATE") {
		t.Fatalf("sealed blob still contains the plaintext")
	}
	got, ok := unsealState(sealed)
	if !ok {
		t.Fatalf("unseal failed")
	}
	if string(got) != string(plain) {
		t.Fatalf("round trip changed the bytes")
	}
}

func TestSealIsNotDeterministic(t *testing.T) {
	// A fresh nonce per call: two seals of the same input must differ, or the
	// same key would produce the same ciphertext and a reader could tell two
	// files hold the same secret.
	a, _ := sealState([]byte("same"))
	b, _ := sealState([]byte("same"))
	if string(a) == string(b) {
		t.Fatalf("two seals of the same input are identical")
	}
}

func TestUnsealRejectsPlaintext(t *testing.T) {
	if _, ok := unsealState([]byte("just some text")); ok {
		t.Fatalf("plaintext was accepted as sealed")
	}
}

func TestUnsealRejectsTampered(t *testing.T) {
	sealed, _ := sealState([]byte("value"))
	// Flip a byte in the base64 body.
	body := []byte(string(sealed))
	body[len(body)-3] ^= 0x01
	if _, ok := unsealState(body); ok {
		t.Fatalf("a tampered blob verified")
	}
}

// A config sealed with the config key must not open with the state key: the two
// labels are separate on purpose.
func TestStateKeyDiffersFromConfigKey(t *testing.T) {
	cfg, err := sealEnv([]byte("SECRET=1"))
	if err != nil {
		t.Fatalf("sealEnv: %v", err)
	}
	if _, ok := unsealState(cfg); ok {
		t.Fatalf("a config-sealed blob opened with the state key")
	}
}

// --- file helpers --------------------------------------------------------

func TestWriteSealedStateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".c2")
	want := []byte("-----BEGIN EC PRIVATE KEY-----\nabc\n")

	if err := writeSealedState(path, want); err != nil {
		t.Fatalf("write: %v", err)
	}

	// The file on disk must not contain the plaintext.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if strings.Contains(string(raw), "PRIVATE KEY") {
		t.Fatalf("the file on disk still holds the key:\n%s", raw)
	}
	if !strings.HasPrefix(string(raw), stateSealPrefix) {
		t.Fatalf("the file is not sealed: %q", string(raw[:16]))
	}

	// Permissions: owner only. On Windows Go's chmod only toggles the read-only
	// bit, so the mode is checked where the mode means something.
	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if runtime.GOOS != "windows" {
		if st.Mode().Perm() != 0600 {
			t.Fatalf("mode is %v, want 0600", st.Mode().Perm())
		}
	}

	got, ok := readStateFile(path)
	if !ok {
		t.Fatalf("readStateFile failed")
	}
	if string(got) != string(want) {
		t.Fatalf("readStateFile returned the wrong bytes")
	}
}

// An install that predates the seal has plaintext on disk. Reading it must
// work, and the read must upgrade the file in place -- deleting it would rotate
// the identity and invalidate every client.
func TestReadStateFileMigratesPlaintext(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".c4")
	plain := []byte("12345678-1234-1234-1234-123456789abc\n")
	if err := os.WriteFile(path, plain, 0600); err != nil {
		t.Fatalf("seed: %v", err)
	}

	got, ok := readStateFile(path)
	if !ok {
		t.Fatalf("readStateFile rejected a plaintext file")
	}
	if string(got) != string(plain) {
		t.Fatalf("readStateFile changed the value")
	}

	// The file on disk must now be sealed.
	raw, _ := os.ReadFile(path)
	if !strings.HasPrefix(string(raw), stateSealPrefix) {
		t.Fatalf("the plaintext file was not migrated: %q", string(raw[:16]))
	}
	if strings.Contains(string(raw), "12345678") {
		t.Fatalf("the UUID is still readable on disk")
	}

	// And a second read still returns the same value.
	again, ok := readStateFile(path)
	if !ok || string(again) != string(plain) {
		t.Fatalf("second read returned %q", again)
	}
}

func TestReadStateFileMissing(t *testing.T) {
	if _, ok := readStateFile(filepath.Join(t.TempDir(), "nope")); ok {
		t.Fatalf("a missing file reported ok")
	}
}

func TestWriteSealedStateIsAtomic(t *testing.T) {
	// A half-written state file is worse than a missing one: the missing one is
	// regenerated, the half-written one is not. The write goes through a temp
	// file and a rename, so a reader never sees a partial file.
	dir := t.TempDir()
	path := filepath.Join(dir, ".c3")

	if err := writeSealedState(path, []byte("first")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := writeSealedState(path, []byte("second")); err != nil {
		t.Fatalf("rewrite: %v", err)
	}

	got, ok := readStateFile(path)
	if !ok || string(got) != "second" {
		t.Fatalf("after rewrite got %q", got)
	}

	// No temp files left behind.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() != ".c3" {
			t.Fatalf("leftover file: %s", e.Name())
		}
	}
}

package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
)

// ---------------------------------------------------------------------------
// Sealed state files
//
// The runtime keeps seven files on the writable layer. Before this, only the
// config was sealed; the rest were plaintext:
//
//	.c1  TLS certificate        PEM, harmless on its own
//	.c2  TLS private key        PEM -- the key for every TLS session
//	.c3  engine cache           the sing-box cache database (cache.db)
//	.c4  instance UUID          the identity every node and every client uses
//	.c5  reality state          the reality keypair plus the short id and
//	                            spider path from every subscription (state.dat)
//	.c7  config                 already sealed
//
// A directory listing said nothing (the names are neutral), but `cat .c5`
// printed a working reality private key, and `cat .c4` printed the UUID that
// every node in the subscription authenticates with. On a panel whose file
// manager is one click away, that is the whole deployment in two commands.
//
// The seal below is the same construction the config already used: AES-256-GCM
// under a key derived from a fixed label, with the label prefix so a plaintext
// file is recognised and migrated on first read.
//
// It is not a secret store. Anything running in this container can derive the
// same key, so it raises the cost of `cat`, of an image layer, and of a support
// bundle -- it does not stop code execution inside the container. That is the
// same boundary the config seal already had, stated there and stated here.
// ---------------------------------------------------------------------------

const (
	stateSealPrefix = "enc:v2:"
	stateSealLabel  = "runtime-state-seal-v1"
)

// stateSealKey derives the key for the state files.
//
// A separate label from the config seal, so a file sealed as config cannot be
// swapped in for a state file (the GCM tag would reject it anyway, but a
// distinct key means the two cannot even be confused).
//
// ---------------------------------------------------------------------------
// PROTOTYPE: fetched seal key (harden round 1, 2026-12-10).
// NOT the default, and not a deployment-contract change: unless the launcher
// supplies STATE_SEAL_KEY, everything below behaves exactly as before and
// this key is the one in use. Do not "finish" this by flipping the default;
// that needs Han's decision, because it changes what a deployment can read.
//
// Why it exists: this constant is public -- it is in the repository, and
// anyone who reads the launcher or the core can derive it and unseal .c5 in
// ~40 lines (red round 1, R6; the accepted cost of M5). A key fetched at
// boot from Han's own server and held only in memory closes the cheap path
// for one attacker: someone who copies the state files off disk after the
// launcher has retired (no URL on disk any more, no key on disk at all).
//
// What it does NOT do (do not oversell it):
//   - It does not stop a live host. The key must be in memory to be used,
//     the fetch URL sits in the launcher file for the seconds before retire,
//     and a host who reads either can fetch the key themselves. A memory
//     dump still wins; this only raises the bar from `cat` to live memory
//     forensics, same as everything else in this round.
//   - It does not cover default.c7 / MODULE_KEY. That file is sealed by CI
//     under the config label (enc:v1:), which the build must be able to
//     produce without Han's per-deployment key. Only files the deployment
//     itself writes (.c1-.c5, the subscription file) use this key.
//   - It does not survive a failed fetch. If the key server is unreachable
//     on a boot where a fetched-key .c5 already exists, the core falls back
//     to the constant key, cannot read the file, and mints a fresh identity
//     (new REALITY keypair, new subscription path). That is the price of
//     the scheme: fail-open to the old key would silently hand the identity
//     back to the constant, fail-closed (refuse to start) would take the
//     service down on every network blip. The fallback below is the
//     migration path, not a silent downgrade: an old constant-sealed file
//     still reads, and the next write re-seals it under the fetched key.
//
// ---------------------------------------------------------------------------
func stateSealKey() []byte {
	sum := sha256.Sum256([]byte(stateSealLabel))
	return sum[:]
}

// stateSealKeyEnv is the environment name the launcher uses to hand a
// fetched key to the core. It must be set before dlopen: the Go runtime
// copies the environment when the core loads, and the launcher fetches the
// key before loading the core. The value is 64 lowercase hex chars (32
// bytes). Anything else is ignored and the constant key is used.
const stateSealKeyEnv = "STATE_SEAL_KEY"

// fetchedSealKey returns the launcher-supplied key, if it is well-formed.
func fetchedSealKey() ([]byte, bool) {
	raw := strings.TrimSpace(os.Getenv(stateSealKeyEnv))
	if len(raw) != 64 {
		return nil, false
	}
	key, err := hex.DecodeString(raw)
	if err != nil || len(key) != 32 {
		return nil, false
	}
	return key, true
}

// sealKeys returns the keys sealState writes with, best first: the fetched
// key when one was supplied, otherwise the public constant.
func sealKeys() [][]byte {
	if key, ok := fetchedSealKey(); ok {
		return [][]byte{key}
	}
	return [][]byte{stateSealKey()}
}

// unsealKeys returns the keys unsealState tries, best first: the fetched key
// when one was supplied, then the public constant (so a file sealed before
// the key was fetched still reads, and the next write upgrades it).
func unsealKeys() [][]byte {
	if key, ok := fetchedSealKey(); ok {
		return [][]byte{key, stateSealKey()}
	}
	return [][]byte{stateSealKey()}
}

// sealState encrypts raw and returns the prefixed, base64 form.
// The key is the fetched key when the launcher supplied one, else the
// public constant (prototype: see stateSealKey).
func sealState(raw []byte) ([]byte, error) {
	block, err := aes.NewCipher(sealKeys()[0])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	blob := gcm.Seal(nonce, nonce, raw, nil)
	return []byte(stateSealPrefix + base64.StdEncoding.EncodeToString(blob)), nil
}

// unsealState decrypts a sealed blob. ok is false when the input is not sealed
// or the tag does not verify, which is how a plaintext file is recognised.
// It tries the fetched key first and the public constant second, so files
// sealed before a key was fetched still open (prototype: see stateSealKey).
func unsealState(raw []byte) ([]byte, bool) {
	text := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(text, stateSealPrefix) {
		return nil, false
	}
	blob, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(text, stateSealPrefix))
	if err != nil {
		return nil, false
	}
	for _, key := range unsealKeys() {
		if plain, ok := unsealStateWithKey(blob, key); ok {
			return plain, true
		}
	}
	return nil, false
}

// unsealStateWithKey is the single-key attempt behind unsealState, exposed
// so tests can prove a fetched-key blob does not open under the constant.
func unsealStateWithKey(blob, key []byte) ([]byte, bool) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, false
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, false
	}
	if len(blob) < gcm.NonceSize() {
		return nil, false
	}
	plain, err := gcm.Open(nil, blob[:gcm.NonceSize()], blob[gcm.NonceSize():], nil)
	if err != nil {
		return nil, false
	}
	return plain, true
}

// writeSealedState writes raw to path, sealed.
//
// The write goes through a temporary file in the same directory and is renamed
// into place: a state file that is half-written when the container is killed is
// worse than a missing one, because the missing one is regenerated and the
// half-written one is not.
func writeSealedState(path string, raw []byte) error {
	sealed, err := sealState(raw)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".s-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() {
		// Remove the temp file if the rename did not happen.
		_ = os.Remove(name)
	}()
	// Tighten the mode before writing, not after: CreateTemp opens with 0600
	// and then widens it to 0666 &^ umask, and a chmod after the write leaves a
	// window where the ciphertext is readable. On a platform where chmod is a
	// no-op the mode is whatever CreateTemp gave, which is the narrowest this
	// can be.
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(sealed); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	// Rename keeps the temp file's mode, so the final file is 0600.
	return os.Rename(name, path)
}

// readStateFile reads path and returns the plaintext.
//
// Four cases, all of which occur on a real deployment:
//
//   - the file is sealed: return the plaintext;
//   - the file is plaintext (an install that predates this): return it as-is
//     and let the caller rewrite it sealed;
//   - the file is sealed but damaged (the prefix is there and the tag does
//     not verify): report false, and leave the bytes alone. Re-sealing the
//     garbage would "wash" it into a file that looks sealed and healthy
//     while the value inside is still garbage, so nothing downstream ever
//     regenerates it;
//   - the file is missing: report false.
//
// A plaintext file is re-sealed in place, which is what makes the upgrade
// transparent: nothing has to be deleted, and the identity survives.
func readStateFile(path string) ([]byte, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	if plain, ok := unsealState(raw); ok {
		return plain, true
	}
	// Sealed in form but the tag does not verify: damaged, not plaintext.
	// Callers treat a false return as "no usable value" and regenerate the
	// file (a new keypair, a re-derived identity), which is the self-heal
	// a damaged file needs. The bytes are left untouched so the damage stays
	// visible instead of being sealed over.
	if strings.HasPrefix(strings.TrimSpace(string(raw)), stateSealPrefix) {
		return nil, false
	}
	// Plaintext from an older build. Seal it now so the next `cat` shows the
	// prefix instead of the key.
	if err := writeSealedState(path, raw); err != nil {
		// A read-only layer is not a reason to fail the boot; the value is
		// still usable, it just stays in the clear.
		return raw, true
	}
	return raw, true
}

package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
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
//	.c3  reality keypair        JSON with privateKey and publicKey
//	.c4  instance UUID          the identity every node and every client uses
//	.c5  reality short id       the sid in every subscription
//	.c7  config                 already sealed
//
// A directory listing said nothing (the names are neutral), but `cat .c3`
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
func stateSealKey() []byte {
	sum := sha256.Sum256([]byte(stateSealLabel))
	return sum[:]
}

// sealState encrypts raw and returns the prefixed, base64 form.
func sealState(raw []byte) ([]byte, error) {
	block, err := aes.NewCipher(stateSealKey())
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
func unsealState(raw []byte) ([]byte, bool) {
	text := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(text, stateSealPrefix) {
		return nil, false
	}
	blob, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(text, stateSealPrefix))
	if err != nil {
		return nil, false
	}
	block, err := aes.NewCipher(stateSealKey())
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
// Three cases, all of which occur on a real deployment:
//
//   - the file is sealed: return the plaintext;
//   - the file is plaintext (an install that predates this): return it as-is
//     and let the caller rewrite it sealed;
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
	// Plaintext from an older build. Seal it now so the next `cat` shows the
	// prefix instead of the key.
	if err := writeSealedState(path, raw); err != nil {
		// A read-only layer is not a reason to fail the boot; the value is
		// still usable, it just stays in the clear.
		return raw, true
	}
	return raw, true
}

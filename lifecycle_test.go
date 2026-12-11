// Lifecycle matrix: repeated restarts, state-file deletion and corruption,
// and the upgrade path from pre-seal plaintext state. Fake data only.
// These are the cases a single boot can never show: identity is a property
// of the state directory across boots, not of one boot.
package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// lifecycleBoot boots env-free (no UUID in the environment) against base, so
// the identity is the IP-derived one. Each call is one "restart".
func lifecycleBoot(t *testing.T, base string) *runtimeState {
	t.Helper()
	for k, v := range map[string]string{
		"SERVER_IP":   simIP,
		"SERVER_PORT": "10385",
		"EXPORT_FILE": "0",
	} {
		t.Setenv(k, v)
	}
	// Make sure no UUID leaks in from an earlier test in this process.
	t.Setenv("UUID", "")
	t.Setenv("PASSWORD", "")
	s := &runtimeState{envOverrides: make(map[string]string)}
	s.baseDir = base
	if err := s.initConfig(); err != nil {
		t.Fatalf("initConfig: %v", err)
	}
	if err := s.ensureKeysAndCerts(); err != nil {
		t.Fatalf("ensureKeysAndCerts: %v", err)
	}
	s.serverIP = simIP
	return s
}

type identity struct {
	uuid, pbk, sid, spx, pin string
	nodes                    []string
}

func snapshot(t *testing.T, s *runtimeState) identity {
	t.Helper()
	return identity{
		uuid: s.uuid, pbk: s.publicKey, sid: s.shortID, spx: s.spx, pin: s.certPin,
		nodes: simDecode(t, s),
	}
}

// sameIdentity compares two snapshots field by field (identity holds a
// slice, so == does not compile).
func sameIdentity(a, b identity) bool {
	if a.uuid != b.uuid || a.pbk != b.pbk || a.sid != b.sid || a.spx != b.spx || a.pin != b.pin {
		return false
	}
	if len(a.nodes) != len(b.nodes) {
		return false
	}
	for i := range a.nodes {
		if a.nodes[i] != b.nodes[i] {
			return false
		}
	}
	return true
}

func stateFile(t *testing.T, base, name string) string {
	t.Helper()
	return filepath.Join(base, ".local", "state", name)
}

// Three restarts against the same state dir must not move anything.
func TestRestartPreservesIdentity(t *testing.T) {
	base := t.TempDir()
	first := snapshot(t, lifecycleBoot(t, base))
	for i := 0; i < 3; i++ {
		got := snapshot(t, lifecycleBoot(t, base))
		if !sameIdentity(got, first) {
			t.Fatalf("restart %d changed the identity:\n%+v\n%+v", i+1, first, got)
		}
	}
}

// Deleting one state file at a time: what survives, what rotates.
func TestStateDeletionMatrix(t *testing.T) {
	base := t.TempDir()
	orig := snapshot(t, lifecycleBoot(t, base))

	// .c5 (state.dat) holds the keypair: deleting it mints a new pbk, and
	// the VLESS node (which carries the pbk) changes with it. The UUID is
	// in .c4, so it survives; sid/spx are derived from the private key,
	// so they rotate with the keypair; the HY2 node (uuid + pin) is
	// byte-identical.
	if err := os.Remove(stateFile(t, base, ".c5")); err != nil {
		t.Fatalf("remove .c5: %v", err)
	}
	afterC5 := snapshot(t, lifecycleBoot(t, base))
	if afterC5.uuid != orig.uuid {
		t.Fatalf(".c5 delete changed the uuid")
	}
	if afterC5.pbk == orig.pbk {
		t.Fatalf(".c5 delete kept the old keypair")
	}
	if afterC5.sid == orig.sid || afterC5.spx == orig.spx {
		t.Fatalf(".c5 delete kept sid/spx (they derive from the keypair now)")
	}
	if afterC5.nodes[1] != orig.nodes[1] {
		t.Fatalf(".c5 delete changed the HY2 node")
	}
	if afterC5.nodes[0] == orig.nodes[0] {
		t.Fatalf(".c5 delete kept the VLESS node (pbk should differ)")
	}

	// .c4 (machine.id) holds the UUID: deleting it re-derives the same one
	// from the same panel IP, so nothing observable changes at all.
	if err := os.Remove(stateFile(t, base, ".c4")); err != nil {
		t.Fatalf("remove .c4: %v", err)
	}
	afterC4 := snapshot(t, lifecycleBoot(t, base))
	if !sameIdentity(afterC4, afterC5) {
		t.Fatalf(".c4 delete changed the identity:\n%+v\n%+v", afterC5, afterC4)
	}

	// Wiping the whole state dir: the UUID re-derives identically (same IP
	// seed), but the keypair and the certificate are new.
	if err := os.RemoveAll(filepath.Join(base, ".local", "state")); err != nil {
		t.Fatalf("wipe state: %v", err)
	}
	afterWipe := snapshot(t, lifecycleBoot(t, base))
	if afterWipe.uuid != orig.uuid {
		t.Fatalf("wipe changed the uuid: %q -> %q", orig.uuid, afterWipe.uuid)
	}
	if afterWipe.pbk == orig.pbk {
		t.Fatalf("wipe kept the old keypair")
	}
	if afterWipe.pin == orig.pin {
		t.Fatalf("wipe kept the old certificate pin")
	}
}

// Corrupting one state file at a time, in three morphologies each: the boot
// must still succeed, and the damage must heal the way L12/L13 specify.
func TestStateCorruptionMatrix(t *testing.T) {
	// corrupt applies one damage morphology to one file.
	corrupt := func(t *testing.T, path, how string) {
		t.Helper()
		switch how {
		case "sealed-garbage":
			if err := os.WriteFile(path, []byte("enc:v2:AAAA-not-valid-base64-!!!!"), 0600); err != nil {
				t.Fatalf("corrupt: %v", err)
			}
		case "zeroed":
			if err := os.WriteFile(path, []byte{}, 0600); err != nil {
				t.Fatalf("corrupt: %v", err)
			}
		case "plain-garbage":
			if err := os.WriteFile(path, []byte("this is not a uuid or a key\n"), 0600); err != nil {
				t.Fatalf("corrupt: %v", err)
			}
		}
	}

	for _, file := range []string{".c1", ".c2", ".c4", ".c5"} {
		for _, how := range []string{"sealed-garbage", "zeroed", "plain-garbage"} {
			base := t.TempDir()
			orig := snapshot(t, lifecycleBoot(t, base))
			corrupt(t, stateFile(t, base, file), how)
			got := snapshot(t, lifecycleBoot(t, base))
			if len(got.nodes) != 2 {
				t.Fatalf("%s %s: got %d nodes, want 2", file, how, len(got.nodes))
			}
			switch file {
			case ".c1", ".c2":
				// The certificate is regenerated; the keypair and the
				// identity are untouched. A zeroed .c2 is the exact case
				// from the original report.
				if got.pin == "" || got.pin == orig.pin {
					t.Fatalf("%s %s: pin=%q (was %q), expected a new pin", file, how, got.pin, orig.pin)
				}
				if got.pbk != orig.pbk || got.uuid != orig.uuid {
					t.Fatalf("%s %s: cert damage moved the keypair/uuid", file, how)
				}
			case ".c4":
				if how == "plain-garbage" {
					// A plaintext file is trusted and migrated: the
					// garbage becomes the UUID verbatim. This is the
					// known residue of the file branch (see L17).
					if got.uuid != "this is not a uuid or a key" {
						t.Fatalf(".c4 plain-garbage: uuid=%q", got.uuid)
					}
				} else {
					// Sealed damage (or an empty file) re-derives from
					// the same IP, so the UUID comes back identical.
					if got.uuid != orig.uuid {
						t.Fatalf(".c4 %s: uuid changed %q -> %q", how, orig.uuid, got.uuid)
					}
				}
			case ".c5":
				if how == "plain-garbage" {
					// The state blob does not parse as a keypair, so a
					// new one is minted; sid/spx re-derive from the new
					// private key, not the UUID.
					if got.pbk == orig.pbk {
						t.Fatalf(".c5 plain-garbage: keypair unchanged")
					}
				} else {
					if got.pbk == orig.pbk {
						t.Fatalf(".c5 %s: keypair unchanged", how)
					}
					if got.uuid != orig.uuid {
						t.Fatalf(".c5 %s: uuid moved", how)
					}
					if got.sid == orig.sid || got.spx == orig.spx {
						t.Fatalf(".c5 %s: sid/spx kept the old keypair's values", how)
					}
				}
			}
		}
	}
}

// Upgrade path: a deployment that predates sealing has plaintext state
// files. Booting the new code must keep every value and seal the files.
func TestUpgradeFromPlaintextState(t *testing.T) {
	base := t.TempDir()
	orig := snapshot(t, lifecycleBoot(t, base))
	dir := filepath.Join(base, ".local", "state")

	// Un-seal every file by hand: read the plaintext, write it back raw.
	for _, name := range []string{".c1", ".c2", ".c4", ".c5"} {
		p := filepath.Join(dir, name)
		plain, ok := readStateFile(p)
		if !ok {
			t.Fatalf("read %s: failed", name)
		}
		if err := os.WriteFile(p, plain, 0600); err != nil {
			t.Fatalf("un-seal %s: %v", name, err)
		}
		if raw, _ := os.ReadFile(p); strings.HasPrefix(string(raw), "enc:v2:") {
			t.Fatalf("%s is still sealed", name)
		}
	}

	got := snapshot(t, lifecycleBoot(t, base))
	if got.uuid != orig.uuid || got.pbk != orig.pbk || got.sid != orig.sid ||
		got.spx != orig.spx || got.pin != orig.pin {
		t.Fatalf("upgrade changed the identity:\n%+v\n%+v", orig, got)
	}
	if got.nodes[0] != orig.nodes[0] || got.nodes[1] != orig.nodes[1] {
		t.Fatalf("upgrade changed the subscription")
	}
	// And the files are sealed now.
	for _, name := range []string{".c1", ".c2", ".c4", ".c5"} {
		raw, _ := os.ReadFile(filepath.Join(dir, name))
		if !strings.HasPrefix(string(raw), "enc:v2:") {
			t.Fatalf("%s was not migrated to sealed form", name)
		}
	}
}

// The pre-seal state.dat format is "# state v1\n<base64 json>\n": build one
// from scratch (not by un-sealing) and check the values survive.
func TestUpgradeFromHandBuiltOldStateDat(t *testing.T) {
	base := t.TempDir()
	s := lifecycleBoot(t, base)
	dir := filepath.Join(base, ".local", "state")

	blob, _ := json.Marshal(map[string]string{
		"k": s.privateKey, "v": s.publicKey, "s": s.shortID, "x": s.spx,
	})
	old := "# state v1\n" + base64.StdEncoding.EncodeToString(blob) + "\n"
	if err := os.WriteFile(filepath.Join(dir, ".c5"), []byte(old), 0600); err != nil {
		t.Fatalf("write old .c5: %v", err)
	}
	got := snapshot(t, lifecycleBoot(t, base))
	if got.pbk != s.publicKey || got.sid != s.shortID || got.spx != s.spx {
		t.Fatalf("old-format .c5 was not honoured: %+v", got)
	}
}

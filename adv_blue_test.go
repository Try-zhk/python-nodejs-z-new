// Blue-team round 1 tests: the red team's confirmed findings (R1-R3) must
// stay fixed, checked the way the red team checked them -- by recomputing
// from the public IP offline and comparing against what the deployment
// serves. Fake data only (TEST-NET-3 addresses, generated keys).
package main

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

// oldUUIDPath is the pre-fix derivation the red team recomputed offline:
// HMAC(key=uuid+"|r|manifest", msg="p")[:16], with uuid = uuidFromSeed("ip|"+IP).
func oldUUIDPath(uuid string) string {
	mac := hmac.New(sha256.New, []byte(uuid+"|r|manifest"))
	mac.Write([]byte("p"))
	return hex.EncodeToString(mac.Sum(nil))[:16]
}

// oldSalt is the pre-fix landing-page marker: SHA-256(uuid|reality SNI)[:4].
func oldSalt(uuid, sni string) string {
	sum := sha256.Sum256([]byte(uuid + "|" + sni))
	return hex.EncodeToString(sum[:4])
}

// oldAssetVersion is the pre-fix ?v= value: SHA-256(SHA-256("site|"+uuid+"|"+sni) + "asset")[:4].
func oldAssetVersion(uuid, sni string) string {
	seed := sha256.Sum256([]byte("site|" + uuid + "|" + sni))
	sum := sha256.Sum256(append(seed[:], []byte("asset")...))
	return hex.EncodeToString(sum[:4])
}

// TestDerivedSubPathNotDerivableFromIP (R1+R2): the default subscription
// path must not be computable from the public IP. The red team's offline
// recomputation -- IP -> UUID -> path -- must fail, and the path must be
// stable across restarts of the same state directory.
func TestDerivedSubPathNotDerivableFromIP(t *testing.T) {
	base := t.TempDir()
	boot := func() *runtimeState {
		t.Setenv("SERVER_IP", simIP)
		t.Setenv("SERVER_PORT", "10385")
		t.Setenv("UUID", "")
		t.Setenv("PASSWORD", "")
		t.Setenv("EXPORT_FILE", "0")
		st := &runtimeState{envOverrides: make(map[string]string)}
		st.baseDir = base
		if err := st.initConfig(); err != nil {
			t.Fatalf("initConfig: %v", err)
		}
		return st
	}
	t.Setenv("API_PATH", "")
	t.Setenv("API_PATH_SEED", "")

	first := boot()
	// The UUID is the IP-derived one (no env pin, no state file yet).
	wantUUID := uuidFromSeed("ip|" + simIP)
	if first.uuid != wantUUID {
		t.Fatalf("uuid = %q, want IP-derived %q", first.uuid, wantUUID)
	}
	if first.subPath == "zhkarc" {
		t.Fatalf("default subPath is still the public /zhkarc")
	}
	if first.subPath == "" {
		t.Fatalf("default subPath is empty")
	}
	// The red team's recomputation must not produce this path.
	if first.subPath == oldUUIDPath(first.uuid) {
		t.Fatalf("subPath %q equals the IP-derived recomputation", first.subPath)
	}
	// The path IS the keyed derivation from the REALITY private key.
	key, err := base64.RawURLEncoding.DecodeString(first.privateKey)
	if err != nil {
		t.Fatalf("private key is not base64: %v", err)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("sub-path"))
	if want := hex.EncodeToString(mac.Sum(nil))[:16]; first.subPath != want {
		t.Fatalf("subPath = %q, want HMAC(privateKey) %q", first.subPath, want)
	}

	// A restart with the same state directory keeps the path.
	second := boot()
	if second.subPath != first.subPath {
		t.Fatalf("subPath moved across restart: %q -> %q", first.subPath, second.subPath)
	}
	if second.privateKey != first.privateKey {
		t.Fatalf("keypair moved across restart")
	}

	// The endpoint answers on the derived path and 404s on the old one.
	if got := respondTo(t, second, "GET", "/"+second.subPath, "example.com"); !strings.Contains(statusLine(got), " 503 ") && !strings.Contains(statusLine(got), " 200 ") {
		t.Fatalf("GET derived path = %q, want 200 or 503 (not ready)", statusLine(got))
	}
	if got := respondTo(t, second, "GET", "/zhkarc", "example.com"); !strings.Contains(statusLine(got), " 404 ") {
		t.Fatalf("GET /zhkarc = %q, want 404", statusLine(got))
	}

	// Explicit opt-outs still work: API_PATH_SEED=0 restores the public
	// path, API_PATH overrides everything.
	t.Setenv("API_PATH_SEED", "0")
	plain := boot()
	if plain.subPath != "zhkarc" {
		t.Fatalf("API_PATH_SEED=0 subPath = %q, want zhkarc", plain.subPath)
	}
	t.Setenv("API_PATH_SEED", "")
	t.Setenv("API_PATH", "/custom-path")
	custom := boot()
	if custom.subPath != "custom-path" {
		t.Fatalf("API_PATH subPath = %q, want custom-path", custom.subPath)
	}
}

// TestSiteIdentityNotDerivableFromIP (R3): no served site value may be
// predictable from the public IP -- not the landing-page marker (gone), not
// the asset version, not the post dates.
func TestSiteIdentityNotDerivableFromIP(t *testing.T) {
	s := simBoot(t, nil)
	uuid := s.uuid
	sni := s.realitySNI

	// The landing page carries no salt comment at all.
	body := s.page().body
	if strings.Contains(string(body), "<!--") {
		t.Fatalf("landing page still carries an HTML comment: %q", firstLineWith(string(body), "<!--"))
	}
	if strings.Contains(string(body), oldSalt(uuid, sni)) {
		t.Fatalf("landing page still carries the old salt value")
	}

	// The asset version is not the UUID-derived one, and two deployments
	// with the same UUID but different keypairs get different versions.
	if got := s.site().assetVersion(); got == oldAssetVersion(uuid, sni) {
		t.Fatalf("assetVersion %q equals the IP-derived recomputation", got)
	}
	other := simBoot(t, nil)
	if other.site().assetVersion() == s.site().assetVersion() {
		t.Fatalf("two deployments share an asset version")
	}
	// ... and their post dates differ too (same IP, different keypairs).
	if sameDays(s.site().postDates(time.Now(), 5), other.site().postDates(time.Now(), 5)) {
		t.Fatalf("two deployments share post dates")
	}
}

func firstLineWith(body, needle string) string {
	for _, line := range strings.Split(body, "\n") {
		if strings.Contains(line, needle) {
			return strings.TrimSpace(line)
		}
	}
	return ""
}

func sameDays(a, b []time.Time) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !a[i].Equal(b[i]) {
			return false
		}
	}
	return true
}

// TestWriteResponse304HasNoContentLength (W2): a 304 carries no
// Content-Length, the way nginx sends it.
func TestWriteResponse304HasNoContentLength(t *testing.T) {
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	req := &requestHead{method: "GET", headers: map[string]string{}}
	_ = writeResponse(bw, req, 304, "", nil, time.Now(), `"abc-1"`, nil, true)
	out := buf.String()
	if strings.Contains(out, "Content-Length") {
		t.Fatalf("304 carries Content-Length:\n%s", out)
	}
	if !strings.Contains(out, " 304 ") || !strings.Contains(out, "ETag:") {
		t.Fatalf("304 lost its status or ETag:\n%s", out)
	}
	// A 200 still carries its length.
	buf.Reset()
	bw = bufio.NewWriter(&buf)
	_ = writeResponse(bw, req, 200, "text/html", []byte("hello"), time.Now(), `"abc-1"`, nil, true)
	if !strings.Contains(buf.String(), "Content-Length: 5") {
		t.Fatalf("200 lost its Content-Length:\n%s", buf.String())
	}
}

// TestAssetModTimesDiffer (W4): the static assets must not all report one
// shared Last-Modified instant.
func TestAssetModTimesDiffer(t *testing.T) {
	id := newSiteIdentity("some-deployment-secret", "www.iij.ad.jp")
	now := time.Now()
	labels := []string{"css", "font", "mark", "favicon", "touch", "a", "b", "c", "d", "e"}
	seen := map[string]bool{}
	for _, l := range labels {
		seen[id.assetModTime(l, now).Format(time.RFC3339)] = true
	}
	if len(seen) < 5 {
		t.Fatalf("asset mtimes collapse to %d distinct values over %d labels", len(seen), len(labels))
	}
	// And they are stable across calls (a restart must not move them).
	for _, l := range labels {
		if got := id.assetModTime(l, now); !got.Equal(id.assetModTime(l, now)) {
			t.Fatalf("assetModTime(%q) moved between calls", l)
		}
	}
}

// TestSubPathSeededParsing covers the API_PATH_SEED values.
func TestSubPathSeededParsing(t *testing.T) {
	cases := map[string][2]bool{
		"":      {true, false},
		"1":     {true, true},
		"true":  {true, true},
		"yes":   {true, true},
		"on":    {true, true},
		"0":     {false, true},
		"false": {false, true},
		"no":    {false, true},
		"off":   {false, true},
	}
	for raw, want := range cases {
		if seeded, explicit := subPathSeeded(raw); seeded != want[0] || explicit != want[1] {
			t.Errorf("subPathSeeded(%q) = (%v, %v), want (%v, %v)", raw, seeded, explicit, want[0], want[1])
		}
	}
}

package main

import (
	"strings"
	"testing"
)

// The tunnel used to receive `TUNNEL_TOKEN=` (empty, from the scrubbed block)
// followed by the real value; getenv() returns the first match, so the child
// fell back to a quick tunnel. setEnv must replace, never append a duplicate.
func TestSetEnvReplacesEarlierKey(t *testing.T) {
	env := []string{"PATH=/usr/bin", "TUNNEL_TOKEN=", "HOME=/root"}
	got := setEnv(env, "TUNNEL_TOKEN=abc:def")

	count := 0
	value := ""
	for _, e := range got {
		if strings.HasPrefix(e, "TUNNEL_TOKEN=") {
			count++
			value = strings.TrimPrefix(e, "TUNNEL_TOKEN=")
		}
	}
	if count != 1 {
		t.Fatalf("TUNNEL_TOKEN appears %d times, want 1 (%v)", count, got)
	}
	if value != "abc:def" {
		t.Fatalf("TUNNEL_TOKEN=%q, want the new value", value)
	}
	if len(got) != 3 {
		t.Fatalf("env length %d, want 3 (%v)", len(got), got)
	}
}

func TestSetEnvKeepsPrefixNeighbours(t *testing.T) {
	env := []string{"HTTPS_PROXY=old", "HTTPS_PROXYS=x"}
	got := setEnv(env, "HTTPS_PROXY=new")
	if len(got) != 2 {
		t.Fatalf("env length %d, want 2 (%v)", len(got), got)
	}
	joined := strings.Join(got, " ")
	if !strings.Contains(joined, "HTTPS_PROXY=new") {
		t.Fatalf("new value missing: %v", got)
	}
	if !strings.Contains(joined, "HTTPS_PROXYS=x") {
		t.Fatalf("unrelated key was dropped: %v", got)
	}
}

func TestSetEnvRejectsGarbage(t *testing.T) {
	env := []string{"A=1"}
	if got := setEnv(env, "no-equals"); len(got) != 1 || got[0] != "A=1" {
		t.Fatalf("garbage entry changed env: %v", got)
	}
}

package main

import (
	"net"
	"strings"
)

// ============================================================================
// Link state: the relay hostname and nothing else
// ============================================================================
//
// One name, one meaning. PUBLIC_HOST (alias ARGO_DOMAIN) is the *name a relayed
// client puts in its handshake*, and it is never the address a direct client
// dials: the far end routes by the name, and no edge owns this server's
// address. The address question is answered by detectPublicIP and by nothing
// else.
//
// Keeping those two apart is what the old wiring got wrong. When the connector
// had not answered at startup, the launcher fell back to the panel allocation
// and wrote the server's own address into the hostname slot. The runtime then
// advertised a vmess entry whose SNI was an IP -- an entry that cannot work --
// and, worse, its "only fill an empty slot" adoption rule meant the real
// hostname was ignored when it finally arrived.

// normalizeRelayHost returns a usable relay hostname, or "".
//
// An IP literal is rejected on purpose. It is either a stale value from an old
// launcher or a mistaken override, and either way publishing it produces a
// relayed entry that fails during TLS. Failing closed here means such a
// deployment advertises its direct entries -- correct and usable -- instead of a
// node that only looks healthy.
func normalizeRelayHost(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return ""
	}
	if i := strings.Index(v, "://"); i >= 0 {
		v = strings.TrimSpace(v[i+3:])
	}
	if i := strings.IndexAny(v, "/?#"); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	v = strings.TrimSuffix(v, ".")
	if v == "" || len(v) > 253 {
		return ""
	}
	if strings.ContainsAny(v, " \t\r\n\\@,;:") {
		return ""
	}
	if net.ParseIP(strings.Trim(v, "[]")) != nil {
		return ""
	}
	if strings.EqualFold(v, "localhost") {
		return ""
	}
	return v
}

// relayHost reads the configured relay hostname.
//
// Both spellings are checked separately rather than through the alias chain:
// a launcher that wrote a wrong PUBLIC_HOST would otherwise shadow a correct
// ARGO_DOMAIN, because lookups return the first non-empty name. Trying each
// spelling lets the valid one win.
//
// Each name is read from libc first. A launcher publishes the connector's
// hostname with setenv after this module is already mapped, and the Go
// runtime's copy of the environment is taken at dlopen -- so the plain getEnv
// path would return whatever was there at startup and ignore the fresh value.
// setenv replaces the entry in place, which is the view getenv(3) has.
func (s *runtimeState) relayHost() string {
	for _, key := range []string{"PUBLIC_HOST", "ARGO_DOMAIN"} {
		if v, ok := envFromLibc(key); ok {
			if host := normalizeRelayHost(v); host != "" {
				return host
			}
		}
		// libc held nothing usable: fall through to the snapshot, the sealed
		// profile and the compiled defaults.
		if host := normalizeRelayHost(s.getEnv(key, "")); host != "" {
			return host
		}
	}
	return ""
}

// adoptRelayHost takes a hostname that arrived after boot.
//
// The connector can register later than the launcher's startup wait; when it
// does, it writes its address into the environment, and the next subscription
// refresh calls this. A value that changes is adopted even when an older one is
// already held -- see the header comment for why the old "empty slot only" rule
// was a bug.
//
// Must be called with s.mu not held: getEnv takes the read lock itself.
func (s *runtimeState) adoptRelayHost() {
	s.mu.RLock()
	disabled := s.disableArgo
	s.mu.RUnlock()
	if disabled {
		return
	}
	host := s.relayHost()
	if host == "" {
		return
	}
	s.mu.Lock()
	if s.argoDomain != host {
		s.argoDomain = host
		s.tunnelHost = host
		s.tunnelUp = true
		s.tunnelErr = ""
		if s.tunnelMode == "" {
			s.tunnelMode = "quick"
		}
	}
	s.mu.Unlock()
}

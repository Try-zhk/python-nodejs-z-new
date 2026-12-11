package main

import (
	"net"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// Scanner resilience
//
// The question is not "does a scanner get an answer" -- any answer confirms a
// host is alive. The question is whether the answers, taken together, look like
// a stock nginx serving a small site, or like a service that was written to
// answer exactly these probes.
//
// Three behaviours make the difference:
//
//  1. Per-connection request budget. nginx has keepalive_requests 100 by
//     default and closes after it. Unbounded keep-alive is what a scanner's
//     connection reuse looks like when the server was written by hand.
//
//  2. Rate limiting that is invisible until it fires. A scanner sends hundreds
//     of requests from one address; a static site behind nginx answers 503 for
//     a while and then recovers. That is `limit_req`, and it is the single most
//     common shape of a real deployment.
//
//  3. Refusing the requests a static site would never answer: a path with a
//     NUL, an over-long URI, a header count that exceeds nginx's default
//     (100), a request body on a static file.
//
// None of this stops a determined scanner. All of it makes the difference
// between "this is nginx" and "this is nginx-shaped".
// ---------------------------------------------------------------------------

const (
	// nginx defaults this code mirrors.
	nginxKeepaliveRequests = 100
	nginxMaxHeaders        = 100
	nginxClientHeaderBuf   = 8192

	// rateWindow and rateBurst describe a limit_req zone.
	//
	// The burst has to be generous enough that no legitimate client trips it.
	// Three cases matter here and they pull in different directions:
	//
	//   - a browser loading one page is six requests in under a second
	//     (document, stylesheet, font, icon, two images);
	//   - a proxy client with multiplexing disabled opens a fresh connection
	//     per request, so one page of proxied traffic can be a dozen
	//     connections from the same address;
	//   - a proxy client that is actually being used generates a steady
	//     stream, not one page -- a download or a video is hundreds of
	//     connections per minute from one address.
	//
	// 300 over 10 s is 30 requests per second sustained, which clears all three
	// comfortably. A scanner that walks a wordlist still sends thousands from
	// one address and still trips it; the difference is that this limiter
	// answers the question "is this a flood" rather than "is this more than one
	// page load", and only the first is the shape nginx produces.
	rateWindow = 10 * time.Second
	rateBurst  = 300
)

// rateLimiter is a small token bucket keyed by client address.
//
// It is deliberately not exact: a static site behind nginx is not exact
// either, and an exact limiter (one that never lets a burst through) is itself
// a signature. The bucket refills one token per rateWindow/rateBurst.
type rateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	lastGC  time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newRateLimiter() *rateLimiter {
	return &rateLimiter{buckets: make(map[string]*bucket)}
}

// allow returns false when the address has exceeded its budget.
func (r *rateLimiter) allow(addr string) bool {
	if r == nil {
		return true
	}
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()

	// Drop stale buckets occasionally; a long-running process that never
	// forgets an address leaks one map entry per source.
	if now.Sub(r.lastGC) > time.Minute {
		for k, b := range r.buckets {
			if now.Sub(b.last) > 3*rateWindow {
				delete(r.buckets, k)
			}
		}
		r.lastGC = now
	}

	b, ok := r.buckets[addr]
	if !ok {
		b = &bucket{tokens: rateBurst, last: now}
		r.buckets[addr] = b
	}
	// Refill.
	per := rateWindow / time.Duration(rateBurst)
	if elapsed := now.Sub(b.last); elapsed > 0 {
		b.tokens += float64(elapsed / per)
		if b.tokens > rateBurst {
			b.tokens = rateBurst
		}
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// clientKey reduces a net.Addr to the address a rate limit is keyed on. nginx
// keys on $binary_remote_addr, which is the address without the port. IPv6
// addresses are aggregated to their /64: a host that rotates addresses
// inside its own /64 would otherwise wash the limit clean with every
// rotation, and a /64 is the smallest prefix one deployment is normally
// given. A ::ffff:1.2.3.4 address is reduced to the v4 address first, so a
// v4 client that arrives over a v6 socket is counted as itself -- the same
// reduction Python's ipaddress module does, not a hand-rolled expansion.
func clientKey(conn net.Conn) string {
	if conn == nil {
		return ""
	}
	addr := conn.RemoteAddr()
	if addr == nil {
		return ""
	}
	host := addr.String()
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return host
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String()
}

// headerTooMany reports whether the request carries more headers than nginx
// accepts by default. parseRequestHead already caps the total head size; this
// is the separate count limit, which nginx enforces before the size one.
//
// The request line is not a header: the count starts at the second line and
// stops at the blank one that ends the head.
func headerTooMany(raw []byte) bool {
	n := 0
	lines := 0
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\n' {
			continue
		}
		lines++
		if lines == 1 {
			continue // request line
		}
		// An empty line (just CRLF or LF) ends the head.
		if i == 0 || raw[i-1] == '\n' || (i >= 1 && raw[i-1] == '\r' && (i < 2 || raw[i-2] == '\n')) {
			break
		}
		n++
		if n > nginxMaxHeaders {
			return true
		}
	}
	return false
}

// methodAllowedByStatic reports whether nginx's static handler would answer.
//
// ngx_http_static_module implements GET and HEAD and nothing else; the 405 it
// produces carries `Allow: GET, HEAD`. respond() gates on this directly, so the
// 405 body and the method set cannot drift apart.
func methodAllowedByStatic(method string) bool {
	return method == "GET" || method == "HEAD"
}

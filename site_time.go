package main

import (
	"crypto/sha256"
	"encoding/hex"
	"time"
)

// ---------------------------------------------------------------------------
// The decoy site's sense of time
//
// A static site is not a snapshot: it has a history. Everything a reviewer can
// see about age is derived from here, and the whole point is that two
// deployments started a minute apart do not look like two deployments started
// a minute apart.
//
// Nothing in this file reads the clock directly except siteNow(). Everything
// else is a pure function of the deployment identity and an absolute instant,
// which is what makes it testable and what makes it stable across restarts:
// the same identity and the same instant always produce the same answer, so a
// restart does not move any timestamp.
// ---------------------------------------------------------------------------

// siteIdentity is the seed for every derived date. It is built from state that
// already survives a restart (the instance UUID and the reality SNI), so no new
// file is needed and no new artifact appears on disk.
type siteIdentity struct {
	seed [32]byte
}

func newSiteIdentity(uuid, sni string) siteIdentity {
	sum := sha256.Sum256([]byte("site|" + uuid + "|" + sni))
	return siteIdentity{seed: sum}
}

// pick returns a deterministic value in [lo, hi) from a labelled stream.
//
// The label separates independent decisions: "epoch" and "gap" draw from the
// same seed but must not move together, or two sites with the same age would
// always have the same gap between posts.
func (id siteIdentity) pick(label string, lo, hi int) int {
	if hi <= lo {
		return lo
	}
	sum := sha256.Sum256(append(id.seed[:], []byte(label)...))
	v := int(sum[0])<<16 | int(sum[1])<<8 | int(sum[2])
	return lo + v%(hi-lo)
}

// siteEpoch is the instant the site "went live": between 7 and 40 months ago.
//
// A site that is three days old and has a full archive is a contradiction; a
// site that is three years old and has one page is a different one. The window
// is wide on purpose because the exact age is not something a visitor can check
// -- what they can check is whether the age is plausible for the content.
func (id siteIdentity) siteEpoch(now time.Time) time.Time {
	days := id.pick("epoch", 210, 1200)
	return dayStart(now.AddDate(0, 0, -days))
}

// dayStart snaps t to midnight UTC.
//
// The dates this file produces are rendered twice: once as a URL path
// (`/journal/2026-11-24`) and once as an HTTP Last-Modified header, which is
// always GMT. Both must name the same day.
//
// Truncate(24*time.Hour) is not this -- it truncates the absolute instant, and
// in any zone off UTC the result lands on some hour of a different local day.
// Local midnight is not this either: 2026-11-24T00:00+08:00 is 2026-11-23T16:00Z,
// and the header would say the 23rd while the path says the 24th.
//
// So the whole site runs on UTC. A deployment in any timezone gets dates that
// agree with its own headers, which is the only property that matters here.
func dayStart(t time.Time) time.Time {
	y, m, d := t.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

// postDates returns the publication dates of the site's posts, newest first.
//
// The gaps are irregular but bounded (between 9 and 70 days), which is what a
// one-person studio produces: not a fixed cadence, and not a wall of same-day
// entries that would say "generated".
func (id siteIdentity) postDates(now time.Time, count int) []time.Time {
	epoch := id.siteEpoch(now)
	out := make([]time.Time, 0, count)
	cursor := dayStart(now.AddDate(0, 0, -id.pick("newest", 2, 25)))
	for i := 0; i < count; i++ {
		if cursor.Before(epoch) {
			break
		}
		out = append(out, cursor)
		cursor = dayStart(cursor.AddDate(0, 0, -id.pick("gap", 9, 70)))
	}
	return out
}

// lastModified is the mtime reported for the whole site.
//
// It is the newest post's date, not the process start and not the container
// build: a site whose index was modified at the moment the container came up
// says exactly that.
func (id siteIdentity) lastModified(now time.Time) time.Time {
	dates := id.postDates(now, 1)
	if len(dates) == 0 {
		return id.siteEpoch(now)
	}
	return dates[0]
}

// assetVersion is the ?v= query the page appends to its stylesheet link.
//
// Real sites bust their cache when a file changes; the value has to look like
// it was generated once, not per request. It is derived from the identity, so
// it is stable for the life of the deployment and different across deployments.
func (id siteIdentity) assetVersion() string {
	sum := sha256.Sum256(append(id.seed[:], []byte("asset")...))
	return hex.EncodeToString(sum[:4])
}

// robotsDisallow returns the paths the site tells crawlers to stay out of.
//
// A robots.txt that says nothing but "Allow: /" is rarer than one with rules,
// and the rules are a place where a real site leaks its own shape: a studio
// with a journal has a /journal/, and a studio with a client area has a
// /clients/. These are chosen from the identity so two deployments do not
// publish the same list.
func (id siteIdentity) robotsDisallow() []string {
	all := []string{"/tmp/", "/.git/", "/admin/", "/draft/", "/preview/", "/clients/"}
	n := id.pick("rules", 2, 5)
	seen := make(map[string]bool, n)
	out := make([]string, 0, n)
	for i := 0; len(out) < n && i < len(all); i++ {
		// Walk the list from a per-identity offset so two deployments do not
		// publish the same rules in the same order.
		idx := (id.pick("rule", 0, len(all)) + i) % len(all)
		p := all[idx]
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

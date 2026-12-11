package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

// --- site identity and dates ---------------------------------------------

func TestSiteIdentityIsStableAndDistinct(t *testing.T) {
	a := newSiteIdentity("uuid-a", "example.com")
	b := newSiteIdentity("uuid-b", "example.com")
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

	// The same identity must produce the same dates across calls, or a restart
	// would move every timestamp on the site.
	if a.siteEpoch(now) != a.siteEpoch(now) {
		t.Fatalf("siteEpoch is not stable")
	}
	// Two deployments must not share a launch date.
	if a.siteEpoch(now) == b.siteEpoch(now) {
		t.Fatalf("two identities produced the same epoch")
	}
}

func TestSiteEpochIsPlausible(t *testing.T) {
	id := newSiteIdentity("uuid", "example.com")
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	epoch := id.siteEpoch(now)
	age := now.Sub(epoch)
	if age < 200*24*time.Hour || age > 1210*24*time.Hour {
		t.Fatalf("epoch age is %v, want between 200 and 1210 days", age)
	}
}

func TestPostDatesDescendingAndBounded(t *testing.T) {
	id := newSiteIdentity("uuid", "example.com")
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	dates := id.postDates(now, 5)
	if len(dates) == 0 {
		t.Fatalf("no post dates")
	}
	for i := 1; i < len(dates); i++ {
		if !dates[i].Before(dates[i-1]) {
			t.Fatalf("dates are not strictly descending: %v then %v", dates[i-1], dates[i])
		}
		gap := dates[i-1].Sub(dates[i])
		if gap < 8*24*time.Hour || gap > 71*24*time.Hour {
			t.Fatalf("gap between posts is %v, want 9..70 days", gap)
		}
	}
	if dates[0].After(now) {
		t.Fatalf("newest post is in the future")
	}
}

// The gaps are irregular, not a fixed cadence: every gap used to be the same
// value (pick("gap", 9, 70) draws one value per label), which made five posts
// exactly 19 days apart. The index is now part of the label, so the gaps
// differ while the dates stay deterministic per identity.
func TestPostDatesGapsAreIrregular(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	for _, uuid := range []string{"uuid", "a", "b", "c", "d", "e", "f", "g"} {
		id := newSiteIdentity(uuid, "example.com")
		dates := id.postDates(now, 6)
		if len(dates) < 6 {
			t.Fatalf("identity %q: only %d dates", uuid, len(dates))
		}
		gaps := make(map[time.Duration]bool)
		for i := 1; i < len(dates); i++ {
			gaps[dates[i-1].Sub(dates[i])] = true
		}
		if len(gaps) == 1 {
			t.Fatalf("identity %q: all %d gaps identical (%v)", uuid, len(dates)-1, dates[0].Sub(dates[1]))
		}
		// Determinism is the other half: the same identity and instant must
		// produce the same irregular gaps, or a restart moves every date.
		again := id.postDates(now, 6)
		for i := range dates {
			if !dates[i].Equal(again[i]) {
				t.Fatalf("identity %q: dates moved between calls", uuid)
			}
		}
	}
}

func TestLastModifiedMatchesNewestPost(t *testing.T) {
	id := newSiteIdentity("uuid", "example.com")
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	if got, want := id.lastModified(now), id.postDates(now, 1)[0]; !got.Equal(want) {
		t.Fatalf("lastModified = %v, newest post = %v", got, want)
	}
}

func TestRobotsRulesAreDistinctAndBounded(t *testing.T) {
	seen := map[string]bool{}
	for _, uuid := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		id := newSiteIdentity(uuid, "example.com")
		rules := id.robotsDisallow()
		if len(rules) < 2 || len(rules) > 4 {
			t.Fatalf("%s: %d rules, want 2..4", uuid, len(rules))
		}
		// No duplicates: a repeated Disallow line is a generated one.
		uniq := map[string]bool{}
		for _, r := range rules {
			if uniq[r] {
				t.Fatalf("%s: duplicate rule %q", uuid, r)
			}
			uniq[r] = true
		}
		seen[strings.Join(rules, ",")] = true
	}
	if len(seen) < 3 {
		t.Fatalf("only %d distinct rule sets across 8 identities", len(seen))
	}
}

func TestAssetVersionIsStable(t *testing.T) {
	id := newSiteIdentity("uuid", "example.com")
	v := id.assetVersion()
	if v != id.assetVersion() {
		t.Fatalf("assetVersion is not stable")
	}
	if len(v) != 8 {
		t.Fatalf("assetVersion is %q, want 8 hex chars", v)
	}
	if v == newSiteIdentity("other", "example.com").assetVersion() {
		t.Fatalf("two identities share an asset version")
	}
}

// --- content pages -------------------------------------------------------

func TestContentPagesAreCoherent(t *testing.T) {
	s := &runtimeState{uuid: "uuid", realitySNI: "example.com"}
	pages := s.contentPages()
	if len(pages) < 5 {
		t.Fatalf("%d pages, want at least 5", len(pages))
	}
	paths := map[string]bool{}
	for _, p := range pages {
		if paths[p.path] {
			t.Fatalf("duplicate page path %q", p.path)
		}
		paths[p.path] = true
		if !strings.HasPrefix(p.path, "/") {
			t.Fatalf("path %q does not start with /", p.path)
		}
		if len(p.body) == 0 {
			t.Fatalf("page %q has an empty body", p.path)
		}
		if !strings.Contains(string(p.body), "<html") {
			t.Fatalf("page %q is not an html document", p.path)
		}
	}
	// The landing page is not in this list; pageFor must still miss it.
	if _, ok := s.pageFor("/"); ok {
		t.Fatalf("pageFor(\"/\") returned a content page")
	}
}

func TestPageForFindsJournalEntry(t *testing.T) {
	s := &runtimeState{uuid: "uuid", realitySNI: "example.com"}
	// Dates come from the deployment anchor, not the clock: a date computed
	// from time.Now() no longer names a page.
	dates := s.site().postDates(s.site().anchor(), 1)
	if len(dates) == 0 {
		t.Skip("no post dates")
	}
	path := "/journal/" + dates[0].Format("2006-01-02")
	page, ok := s.pageFor(path)
	if !ok {
		t.Fatalf("pageFor(%q) missed", path)
	}
	if !page.modified.Equal(dates[0]) {
		t.Fatalf("page mtime %v, want %v", page.modified, dates[0])
	}
}

// Every URL in the sitemap must resolve, or the sitemap is a lie that one
// crawler walk exposes.
func TestSitemapUrlsResolve(t *testing.T) {
	s := &runtimeState{uuid: "uuid", realitySNI: "example.com"}
	xml := string(s.sitemap("example.com"))
	if !strings.Contains(xml, "<?xml") || !strings.Contains(xml, "</urlset>") {
		t.Fatalf("sitemap is not well formed:\n%s", xml)
	}
	locs := strings.Count(xml, "<loc>")
	if locs < 5 {
		t.Fatalf("sitemap lists %d urls, want at least 5", locs)
	}

	for _, chunk := range strings.Split(xml, "<loc>")[1:] {
		loc := chunk[:strings.Index(chunk, "</loc>")]
		path := strings.TrimPrefix(loc, "https://example.com")
		if path == "/" {
			continue // the landing page is served separately
		}
		if _, ok := s.pageFor(path); !ok {
			t.Fatalf("sitemap lists %q but pageFor misses it", path)
		}
	}
}

// The sitemap's lastmod for a page must equal that page's own Last-Modified,
// or a crawler sees two different dates for one document.
func TestSitemapDatesMatchPages(t *testing.T) {
	s := &runtimeState{uuid: "uuid", realitySNI: "example.com"}
	xml := string(s.sitemap("example.com"))
	for _, p := range s.contentPages() {
		want := "<loc>https://example.com" + p.path + "</loc><lastmod>" +
			p.modified.Format("2006-01-02") + "</lastmod>"
		if !strings.Contains(xml, want) {
			t.Fatalf("sitemap missing %s", want)
		}
	}
}

// A post's URL and its Last-Modified header must name the same day.
//
// The URL uses the date's own formatting and the header is always GMT, so a
// date built from local midnight renders as two different days in any zone off
// UTC: 2026-11-24T00:00+08:00 is 2026-11-23T16:00Z, and the sitemap says the
// 24th while the page says the 23rd. That was a real bug, caught by
// tools/audit_disguise.py, and this keeps it fixed.
func TestPostDatesAreUTCAligned(t *testing.T) {
	// A zone far enough from UTC that any local-time construction shows up.
	loc := time.FixedZone("UTC+13", 13*3600)
	now := time.Date(2026, 12, 6, 21, 0, 0, 0, loc)

	id := newSiteIdentity("uuid", "example.com")
	for _, d := range id.postDates(now, 5) {
		if d.Location() != time.UTC {
			t.Fatalf("post date %v is in %v, want UTC", d, d.Location())
		}
		h, m, s := d.Clock()
		if h != 0 || m != 0 || s != 0 {
			t.Fatalf("post date %v is not midnight UTC", d)
		}
		// The two renderings of the same instant must agree.
		pathDay := d.Format("2006-01-02")
		headerDay := d.UTC().Format("2006-01-02")
		if pathDay != headerDay {
			t.Fatalf("path says %s, header says %s", pathDay, headerDay)
		}
	}
}

func TestSiteEpochIsUTC(t *testing.T) {
	loc := time.FixedZone("UTC-11", -11*3600)
	now := time.Date(2026, 12, 6, 23, 0, 0, 0, loc)
	epoch := newSiteIdentity("uuid", "example.com").siteEpoch(now)
	if epoch.Location() != time.UTC {
		t.Fatalf("siteEpoch is in %v, want UTC", epoch.Location())
	}
	if h, m, _ := epoch.Clock(); h != 0 || m != 0 {
		t.Fatalf("siteEpoch %v is not midnight UTC", epoch)
	}
}

// --- rate limiter --------------------------------------------------------

func TestRateLimiterAllowsBurstThenBlocks(t *testing.T) {
	r := newRateLimiter()
	allowed := 0
	for i := 0; i < rateBurst; i++ {
		if r.allow("10.0.0.1") {
			allowed++
		}
	}
	if allowed != rateBurst {
		t.Fatalf("burst allowed %d, want %d", allowed, rateBurst)
	}
	if r.allow("10.0.0.1") {
		t.Fatalf("limiter allowed a request past the burst")
	}
	// A different address has its own budget.
	if !r.allow("10.0.0.2") {
		t.Fatalf("limiter blocked an unrelated address")
	}
}

func TestRateLimiterRefills(t *testing.T) {
	r := newRateLimiter()
	for i := 0; i < rateBurst; i++ {
		r.allow("10.0.0.1")
	}
	// Backdate the bucket instead of sleeping.
	r.mu.Lock()
	r.buckets["10.0.0.1"].last = r.buckets["10.0.0.1"].last.Add(-rateWindow)
	r.mu.Unlock()
	if !r.allow("10.0.0.1") {
		t.Fatalf("limiter did not refill after a window")
	}
}

func TestNilLimiterAllows(t *testing.T) {
	var r *rateLimiter
	if !r.allow("10.0.0.1") {
		t.Fatalf("nil limiter blocked")
	}
}

// --- access log ----------------------------------------------------------

func TestAccessLogWritesCombinedFormat(t *testing.T) {
	dir := t.TempDir()
	log := newAccessLog(dir)
	log.Write("203.0.113.9", "GET", "/", "HTTP/1.1", 200, 1632,
		"https://example.com/", "Mozilla/5.0 (X11; Linux x86_64)")
	log.Close()

	raw, ok := readFileTrim(dir + "/" + accessLogName)
	if !ok || raw == "" {
		t.Fatalf("no log written")
	}
	// remote - - [time] "request" status bytes "referer" "ua"
	for _, want := range []string{
		`203.0.113.9 - - [`,
		`"GET / HTTP/1.1" 200 1632`,
		`"https://example.com/"`,
		`"Mozilla/5.0 (X11; Linux x86_64)"`,
	} {
		if !strings.Contains(raw, want) {
			t.Fatalf("log line missing %q:\n%s", want, raw)
		}
	}
}

func TestAccessLogEscapesInjection(t *testing.T) {
	dir := t.TempDir()
	log := newAccessLog(dir)
	log.Write("203.0.113.9", "GET", "/a\nb", "HTTP/1.1", 404, 0, "", "")
	log.Close()

	// Read the file raw: readFileTrim strips the trailing newline, which is
	// exactly what this test counts.
	raw, err := os.ReadFile(dir + "/" + accessLogName)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if strings.Count(string(raw), "\n") != 1 {
		t.Fatalf("a newline in the target split the log entry:\n%q", raw)
	}
	if !strings.Contains(string(raw), `\x0a`) {
		t.Fatalf("newline was not escaped:\n%q", raw)
	}
}

func TestAccessLogRotates(t *testing.T) {
	dir := t.TempDir()
	log := newAccessLog(dir)
	// Open the file first, then force the size so the next write rotates.
	log.Write("203.0.113.1", "GET", "/", "HTTP/1.1", 200, 10, "", "")
	log.size = accessLogLimit + 1
	log.Write("203.0.113.9", "GET", "/", "HTTP/1.1", 200, 10, "", "")
	log.Close()

	rotated, ok := readFileTrim(dir + "/" + accessLogName + ".1")
	if !ok {
		t.Fatalf("rotated file missing")
	}
	if !strings.Contains(rotated, "203.0.113.1") {
		t.Fatalf("rotated file does not hold the first line:\n%s", rotated)
	}
	current, ok := readFileTrim(dir + "/" + accessLogName)
	if !ok {
		t.Fatalf("new log missing")
	}
	if strings.Contains(current, "203.0.113.1") {
		t.Fatalf("the new file still carries the rotated line:\n%s", current)
	}
}

// --- request shape -------------------------------------------------------

func TestHeaderTooMany(t *testing.T) {
	build := func(n int) string {
		var b strings.Builder
		b.WriteString("GET / HTTP/1.1\r\n")
		for i := 0; i < n; i++ {
			b.WriteString("X-A: b\r\n")
		}
		b.WriteString("\r\n")
		return b.String()
	}
	if headerTooMany([]byte(build(nginxMaxHeaders))) {
		t.Fatalf("rejected exactly %d headers", nginxMaxHeaders)
	}
	if !headerTooMany([]byte(build(nginxMaxHeaders + 1))) {
		t.Fatalf("accepted more than %d headers", nginxMaxHeaders)
	}
}

func TestMethodAllowedByStatic(t *testing.T) {
	for _, m := range []string{"GET", "HEAD"} {
		if !methodAllowedByStatic(m) {
			t.Fatalf("%s rejected", m)
		}
	}
	for _, m := range []string{"POST", "PUT", "DELETE", "OPTIONS", "TRACE", "PATCH"} {
		if methodAllowedByStatic(m) {
			t.Fatalf("%s accepted", m)
		}
	}
}

// A scanner path must be answered exactly like any other missing file. The
// server does not special-case them -- that is the point: a static site does
// not know what /wp-login.php is, it just does not have it, so the answer is
// the same 404 as for a path nobody has ever used.
func TestScannerPathsUseTheNormal404(t *testing.T) {
	s := &runtimeState{port: 3000, subPath: "zhkarc"}
	normal := respondTo(t, s, "GET", "/definitely-not-a-page", "example.com")
	for _, p := range []string{
		"/wp-login.php", "/.env", "/xmlrpc.php", "/.git/config",
		"/admin.php", "/phpmyadmin/",
	} {
		got := respondTo(t, s, "GET", p, "example.com")
		// Same status, same headers, same body length: a scanner learns
		// nothing from the shape of the answer.
		if statusLine(got) != statusLine(normal) {
			t.Fatalf("%s answered %q, plain 404 answered %q",
				p, statusLine(got), statusLine(normal))
		}
		if bodyLen(got) != bodyLen(normal) {
			t.Fatalf("%s body is %d bytes, plain 404 is %d",
				p, bodyLen(got), bodyLen(normal))
		}
	}
}

// bodyLen returns the Content-Length header value, or -1.
func bodyLen(resp string) int {
	head, _, _ := strings.Cut(resp, "\r\n\r\n")
	for _, line := range strings.Split(head, "\r\n") {
		if strings.HasPrefix(line, "Content-Length: ") {
			n := 0
			for _, c := range strings.TrimPrefix(line, "Content-Length: ") {
				if c < '0' || c > '9' {
					return -1
				}
				n = n*10 + int(c-'0')
			}
			return n
		}
	}
	return -1
}

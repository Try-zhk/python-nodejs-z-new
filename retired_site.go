package main

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// The retired site: the live site, baked into the launcher at retirement
// ---------------------------------------------------------------------------
//
// Retirement rewrites the launcher into a static server. The old rewrite
// changed the site's identity -- the live port served an English "Kestrel
// Studio" design practice, the retired file served a Chinese-commented
// "Images" gallery with /img/, /thumb/ and /api/list -- so a restart changed
// what the port claimed to be, and the downloaded images were never served
// by the live site at all (an orphan directory).
//
// The rewrite below bakes the live site into the replacement instead: the
// same pages, the same assets, the same robots rules and sitemap dates, the
// same nginx-shaped ETags and per-asset Last-Modified times. A restart
// changes the process behind the port, not the site on it. The baked copy is
// a snapshot -- the journal dates stop advancing after the restart, the way
// a static site's do -- but nothing contradicts what the port served before.
//
// The JSON blob is embedded in the Python or Node template (see
// retired_python.go / retired_node.go); the templates do no fetching and no
// generation of their own.

// retiredResource is one baked URL: body plus the validators the live core
// serves for it. CC/NoSniff/Frame are the live core's per-route extras for
// this URL (Cache-Control, X-Content-Type-Options, X-Frame-Options): the
// retired server must send the same headers the live one did, in the same
// order, or a restart changes the answers. They are empty/false where the
// live core sends nothing (robots, sitemap, icons).
type retiredResource struct {
	Path    string `json:"path"`
	Type    string `json:"type"`
	ETag    string `json:"etag"`
	Mod     string `json:"mod"`
	Body    string `json:"body"`
	CC      string `json:"cc,omitempty"`
	NoSniff bool   `json:"nosniff,omitempty"`
	Frame   bool   `json:"frame,omitempty"`
}

// retiredSitemapEntry is one sitemap URL; the host is filled in per request
// by the retired server, the way the live core fills it in from the request.
type retiredSitemapEntry struct {
	Loc     string `json:"loc"`
	LastMod string `json:"lastmod"`
	Freq    string `json:"freq"`
}

// retiredSite is everything a retired server needs to answer like the live
// one. Error bodies are the live core's nginx-shaped pages, base64 so the
// blob stays ASCII. SitemapMod is the Last-Modified the live core sends for
// /sitemap.xml -- the site's last change at bake time, not the landing
// page's cached mtime (the two can differ by a day, and a sitemap that gets
// older across a restart is a contradiction).
type retiredSite struct {
	Resources      []retiredResource     `json:"resources"`
	Robots         []string              `json:"robots"`
	Sitemap        []retiredSitemapEntry `json:"sitemap"`
	SitemapMod     string                `json:"sitemapmod"`
	BadRequest     string                `json:"badrequest"`
	NotFound       string                `json:"notfound"`
	NotAllowed     string                `json:"notallowed"`
	NotSatisfiable string                `json:"notsatisfiable"`
	URITooLarge    string                `json:"uritoolarge"`
	HeaderTooLarge string                `json:"headertoolarge"`
	Moved          string                `json:"moved"`
}

// retiredFallbackLanding is the landing page used when the live pages cannot
// be rendered at retirement (a runtimeState that never booted). It is the
// same brand and the same shape as the live landing page, shortened: a
// restart must never change the site's identity, even on this path.
const retiredFallbackLanding = `<!DOCTYPE html><html lang="en" data-theme="light"><head>` +
	`<meta charset="UTF-8">` +
	`<meta name="viewport" content="width=device-width, initial-scale=1.0">` +
	`<title>Kestrel Studio — Design &amp; Engineering Practice</title>` +
	`<link rel="stylesheet" href="/assets/app.css?v=1">` +
	`</head><body><header><div class="container">` +
	`<a class="brand" href="/">Kestrel Studio</a>` +
	`<nav><a href="/journal">Journal</a><a href="/about">About</a>` +
	`<a href="/work">Work</a></nav></div></header><main><div class="container">` +
	`<h1>Designing quiet software and enduring digital systems.</h1>` +
	`<p>Kestrel is an independent design and engineering practice.</p>` +
	`</div></main><footer><div class="container">` +
	`<span>&copy; 2026 Kestrel Studio GmbH.</span></div></footer></body></html>`

// buildRetiredSite renders the live site into the baked form.
func (s *runtimeState) buildRetiredSite() retiredSite {
	// Dates come from the deployment anchor, not the clock: the baked copy
	// must agree with what the live port served, and the live port's dates
	// are anchored too -- baking with time.Now() would stamp the sitemap
	// with the retirement day instead of the site's own last change.
	now := s.site().anchor()
	id := s.site()
	out := retiredSite{
		Robots:         id.robotsDisallow(),
		BadRequest:     base64.StdEncoding.EncodeToString(nginxErrorPage(400)),
		NotFound:       base64.StdEncoding.EncodeToString(nginxErrorPage(404)),
		NotAllowed:     base64.StdEncoding.EncodeToString(nginxErrorPage(405)),
		NotSatisfiable: base64.StdEncoding.EncodeToString(nginxErrorPage(416)),
		URITooLarge:    base64.StdEncoding.EncodeToString(nginxErrorPage(414)),
		HeaderTooLarge: base64.StdEncoding.EncodeToString(nginxErrorPage(431)),
		Moved:          base64.StdEncoding.EncodeToString(nginxErrorPage(301)),
	}

	// add bakes one URL. etag is usually the nginx-shaped validator for the
	// body; the favicon SVG passes "" because the live core sends no ETag
	// for it (it has no Last-Modified either, so there is nothing to
	// revalidate). cc/nosniff/frame are the live core's per-route extras
	// for this URL -- the same values, sent in the same order, as the live
	// port. The content type is the live one verbatim: the live core sends
	// "text/html" for pages, with no charset suffix.
	add := func(path, ctype string, body []byte, mod time.Time, etag, cc string, nosniff, frame bool) {
		entry := retiredResource{
			Path:    path,
			Type:    ctype,
			ETag:    etag,
			Body:    base64.StdEncoding.EncodeToString(body),
			CC:      cc,
			NoSniff: nosniff,
			Frame:   frame,
		}
		if !mod.IsZero() {
			entry.Mod = httpDate(mod)
		}
		out.Resources = append(out.Resources, entry)
	}

	page := s.page()
	add("/", "text/html", page.body, page.modTime, nginxETag(page.body),
		"public, max-age=60", true, true)
	for _, p := range s.contentPages() {
		add(p.path, "text/html", p.body, p.modified, nginxETag(p.body),
			"public, max-age=300", true, true)
	}
	if body, ctype, mt, ok := s.staticAsset("/assets/app.css"); ok {
		add("/assets/app.css", ctype, body, mt, nginxETag(body),
			"public, max-age=604800", false, false)
	}
	if body, ctype, mt, ok := s.staticAsset("/assets/fonts/inter-subset.woff2"); ok {
		add("/assets/fonts/inter-subset.woff2", ctype, body, mt, nginxETag(body),
			"public, max-age=604800", false, false)
	}
	if body, ctype, mt, ok := s.staticAsset("/assets/img/mark.svg"); ok {
		add("/assets/img/mark.svg", ctype, body, mt, nginxETag(body),
			"public, max-age=604800", false, false)
	}
	add("/favicon.svg", "image/svg+xml",
		[]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="8" fill="#141517"/></svg>`),
		time.Time{}, "", "public, max-age=86400", false, false)
	add("/favicon.ico", "image/x-icon", faviconICO, id.assetModTime("favicon", now),
		nginxETag(faviconICO), "public, max-age=86400", false, false)
	add("/apple-touch-icon.png", "image/png", appleTouchIcon, id.assetModTime("touch", now),
		nginxETag(appleTouchIcon), "public, max-age=86400", false, false)
	add("/apple-touch-icon-precomposed.png", "image/png", appleTouchIcon, id.assetModTime("touch", now),
		nginxETag(appleTouchIcon), "public, max-age=86400", false, false)

	out.SitemapMod = httpDate(id.lastModified(now))

	out.Sitemap = append(out.Sitemap, retiredSitemapEntry{
		Loc:     "/",
		LastMod: id.lastModified(now).Format("2006-01-02"),
		Freq:    "weekly",
	})
	for _, p := range s.contentPages() {
		out.Sitemap = append(out.Sitemap, retiredSitemapEntry{
			Loc:     p.path,
			LastMod: p.modified.Format("2006-01-02"),
			Freq:    "monthly",
		})
	}
	return out
}

// buildRetiredServer renders the replacement for the launcher at target:
// the Python server for a .py launcher, the Node server for a .js one.
// The two templates serve the same baked site; a .js file retiring into a
// Python script (the old behaviour) is what made `node index.js` fail after
// a restart.
//
// On any failure to render the live site, the fallback is a minimal Kestrel
// landing page in the same template -- same brand, same routes that exist --
// never the old gallery, and never an empty file.
func (s *runtimeState) buildRetiredServer(target string) (script string) {
	defer func() {
		if recover() != nil {
			script = s.retiredFallback(target)
		}
	}()
	site := s.buildRetiredSite()
	if len(site.Resources) == 0 {
		return s.retiredFallback(target)
	}
	data, err := json.Marshal(site)
	if err != nil {
		return s.retiredFallback(target)
	}
	if strings.HasSuffix(strings.ToLower(target), ".js") {
		return strings.Replace(retiredJSTemplate, "__SITE_JSON__", string(data), 1)
	}
	return strings.Replace(retiredPythonTemplate, "__SITE_JSON__", string(data), 1)
}

// retiredFallback is the minimal retired server: the same template, with a
// site that holds only the landing page. Used when the live pages cannot be
// rendered, so a failure to bake never leaves the launcher in place and
// never resurrects the gallery.
func (s *runtimeState) retiredFallback(target string) string {
	// The fallback landing page carries the live asset version and the live
	// robots rules, not the placeholder ?v=1 and the single /admin/ rule the
	// old fallback used: a restart must not change the site's identity even
	// on this path, and the fallback is still a Kestrel page with the live
	// landing page's headers.
	landing := strings.Replace(retiredFallbackLanding,
		"/assets/app.css?v=1", "/assets/app.css?v="+s.site().assetVersion(), 1)
	site := retiredSite{
		Resources: []retiredResource{{
			Path:    "/",
			Type:    "text/html",
			ETag:    nginxETag([]byte(landing)),
			Body:    base64.StdEncoding.EncodeToString([]byte(landing)),
			CC:      "public, max-age=60",
			NoSniff: true,
			Frame:   true,
		}},
		Robots:         s.site().robotsDisallow(),
		SitemapMod:     httpDate(s.site().lastModified(s.site().anchor())),
		BadRequest:     base64.StdEncoding.EncodeToString(nginxErrorPage(400)),
		NotFound:       base64.StdEncoding.EncodeToString(nginxErrorPage(404)),
		NotAllowed:     base64.StdEncoding.EncodeToString(nginxErrorPage(405)),
		NotSatisfiable: base64.StdEncoding.EncodeToString(nginxErrorPage(416)),
		URITooLarge:    base64.StdEncoding.EncodeToString(nginxErrorPage(414)),
		HeaderTooLarge: base64.StdEncoding.EncodeToString(nginxErrorPage(431)),
		Moved:          base64.StdEncoding.EncodeToString(nginxErrorPage(301)),
	}
	data, err := json.Marshal(site)
	if err != nil {
		data = []byte("{}")
	}
	if strings.HasSuffix(strings.ToLower(target), ".js") {
		return strings.Replace(retiredJSTemplate, "__SITE_JSON__", string(data), 1)
	}
	return strings.Replace(retiredPythonTemplate, "__SITE_JSON__", string(data), 1)
}

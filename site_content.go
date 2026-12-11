package main

import (
	"fmt"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Content the site actually has
//
// The landing page is one file. A site with exactly one file is checkable in
// two requests: fetch /robots.txt, follow the Sitemap line, and count the URLs.
// This file gives the deployment a small but coherent set of pages -- a journal
// with dated entries, an about page, a work page -- so that the sitemap is not
// a lie and a crawler that walks it finds something at every URL.
//
// All of it is generated from the site identity: stable for the life of the
// deployment, different across deployments, and never written to disk.
// ---------------------------------------------------------------------------

// pageSlug is one URL the site serves.
type pageSlug struct {
	path     string
	title    string
	modified time.Time
	body     []byte
}

// contentPages returns every page besides the landing page.
//
// The journal entries carry the dates from postDates(), so the newest post's
// Last-Modified is the same instant the site reports as its own last change --
// a sitemap whose dates disagree with the pages it lists is a generated one.
func (s *runtimeState) contentPages() []pageSlug {
	id := s.site()
	now := id.anchor()
	dates := id.postDates(now, 5)

	pages := make([]pageSlug, 0, len(dates)+2)

	titles := []string{
		"Against bloat",
		"Tabular numerals",
		"Notes on a slow build",
		"Type at small sizes",
		"Keeping the archive readable",
	}
	for i, d := range dates {
		slug := fmt.Sprintf("/journal/%s", d.Format("2006-01-02"))
		title := titles[i%len(titles)]
		pages = append(pages, pageSlug{
			path:     slug,
			title:    title,
			modified: d,
			body:     s.journalEntry(title, d),
		})
	}

	pages = append(pages,
		pageSlug{
			path:     "/journal",
			title:    "Journal",
			modified: id.lastModified(now),
			body:     s.journalIndex(dates, titles),
		},
		pageSlug{
			path:     "/about",
			title:    "About",
			modified: id.siteEpoch(now),
			body:     s.aboutPage(),
		},
		pageSlug{
			path:     "/work",
			title:    "Work",
			modified: id.lastModified(now),
			body:     s.workPage(),
		},
	)
	return pages
}

// pageFor returns the page at path, or false.
func (s *runtimeState) pageFor(path string) (pageSlug, bool) {
	for _, p := range s.contentPages() {
		if p.path == path {
			return p, true
		}
	}
	return pageSlug{}, false
}

// sitemap lists the landing page and every content page, with the same dates
// the pages themselves report.
func (s *runtimeState) sitemap(host string) []byte {
	id := s.site()
	now := id.anchor()

	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>`)
	b.WriteString(`<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">`)

	write := func(loc string, mod time.Time, freq string) {
		b.WriteString("<url><loc>https://")
		b.WriteString(host)
		b.WriteString(loc)
		b.WriteString("</loc><lastmod>")
		b.WriteString(mod.Format("2006-01-02"))
		b.WriteString("</lastmod><changefreq>")
		b.WriteString(freq)
		b.WriteString("</changefreq></url>")
	}

	write("/", id.lastModified(now), "weekly")
	for _, p := range s.contentPages() {
		write(p.path, p.modified, "monthly")
	}
	b.WriteString("</urlset>")
	return []byte(b.String())
}

// shell wraps page content in the same document skeleton as the landing page,
// so every page carries the same stylesheet and the same header.
func (s *runtimeState) shell(title, inner string) []byte {
	ver := s.site().assetVersion()
	var b strings.Builder
	b.WriteString("<!DOCTYPE html><html lang=\"en\" data-theme=\"light\"><head>")
	b.WriteString("<meta charset=\"UTF-8\">")
	b.WriteString("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">")
	b.WriteString("<title>" + title + " — Kestrel</title>")
	b.WriteString("<link rel=\"stylesheet\" href=\"/assets/app.css?v=" + ver + "\">")
	b.WriteString("</head><body><main class=\"container\">")
	b.WriteString("<header class=\"nav-inner\"><a class=\"brand\" href=\"/\">Kestrel</a>")
	b.WriteString("<nav class=\"nav-links\"><a href=\"/work\">Work</a>")
	b.WriteString("<a href=\"/journal\">Journal</a><a href=\"/about\">About</a></nav></header>")
	b.WriteString(inner)
	b.WriteString("<footer class=\"muted\" style=\"margin:48px 0 32px;font-size:13px\">")
	b.WriteString("&copy; Kestrel Studio</footer>")
	b.WriteString("</main></body></html>")
	return []byte(b.String())
}

func (s *runtimeState) journalIndex(dates []time.Time, titles []string) []byte {
	var b strings.Builder
	b.WriteString("<section style=\"margin-top:48px\"><h1>Journal</h1>")
	b.WriteString("<p class=\"muted\">Notes on typography, tooling and the occasional build.</p>")
	b.WriteString("<ul style=\"margin-top:32px;list-style:none;padding:0\">")
	for i, d := range dates {
		slug := "/journal/" + d.Format("2006-01-02")
		b.WriteString("<li style=\"padding:16px 0;border-bottom:1px solid var(--border)\">")
		b.WriteString("<a href=\"" + slug + "\">" + titles[i%len(titles)] + "</a>")
		b.WriteString("<div class=\"muted\" style=\"font-size:13px\">")
		b.WriteString(d.Format("2 January 2006"))
		b.WriteString("</div></li>")
	}
	b.WriteString("</ul></section>")
	return s.shell("Journal", b.String())
}

func (s *runtimeState) journalEntry(title string, date time.Time) []byte {
	var b strings.Builder
	b.WriteString("<article style=\"margin-top:48px;max-width:680px\">")
	b.WriteString("<h1>" + title + "</h1>")
	b.WriteString("<p class=\"muted\" style=\"font-size:13px\">")
	b.WriteString(date.Format("2 January 2006"))
	b.WriteString("</p>")
	b.WriteString("<p style=\"margin-top:24px\">The obvious answer is usually the one that ")
	b.WriteString("survives contact with a real schedule. What follows is what changed ")
	b.WriteString("after living with the first version for a few months.</p>")
	b.WriteString("<p style=\"margin-top:16px\">Most of the work was subtraction: ")
	b.WriteString("removing a layer that only existed because it was easy to add, ")
	b.WriteString("then checking that nothing downstream depended on it.</p>")
	b.WriteString("<p style=\"margin-top:32px\"><a href=\"/journal\">&larr; All entries</a></p>")
	b.WriteString("</article>")
	return s.shell(title, b.String())
}

func (s *runtimeState) aboutPage() []byte {
	var b strings.Builder
	b.WriteString("<section style=\"margin-top:48px;max-width:680px\">")
	b.WriteString("<h1>About</h1>")
	b.WriteString("<p style=\"margin-top:24px\">Kestrel is a two-person studio working on ")
	b.WriteString("digital products: interfaces, design systems, and the tooling that ")
	b.WriteString("keeps them consistent as they grow.</p>")
	b.WriteString("<p style=\"margin-top:16px\">We take a small number of projects at a ")
	b.WriteString("time. Most of our work is long-running: a product that ships weekly ")
	b.WriteString("for two years needs a different kind of attention than a launch.</p>")
	b.WriteString("<h2 style=\"margin-top:40px\">Contact</h2>")
	b.WriteString("<p style=\"margin-top:12px\">hello@kestrel.studio</p>")
	b.WriteString("</section>")
	return s.shell("About", b.String())
}

func (s *runtimeState) workPage() []byte {
	var b strings.Builder
	b.WriteString("<section style=\"margin-top:48px\"><h1>Work</h1>")
	b.WriteString("<div style=\"margin-top:32px;display:grid;gap:20px\">")
	cases := [][2]string{
		{"Helios Observatory", "Browser-based workstation plotting multi-channel environmental telemetry at 60fps."},
		{"Nordic Mono Specimen", "Interactive specimen demonstrating optical sizing and tabular alignment across variable axes."},
		{"Fieldnote", "Offline-first note capture with conflict-free sync across four devices."},
	}
	for _, c := range cases {
		b.WriteString("<article class=\"card\"><h2>" + c[0] + "</h2>")
		b.WriteString("<p class=\"muted\" style=\"margin-top:8px\">" + c[1] + "</p></article>")
	}
	b.WriteString("</div></section>")
	return s.shell("Work", b.String())
}

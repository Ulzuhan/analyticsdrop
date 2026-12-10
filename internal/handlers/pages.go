package handlers

import (
	"html"
	"net/http"
	"strconv"
	"strings"

	"github.com/Ulzuhan/analyticsdrop/internal/auth"
)

// pageCSS is AnalyticsDrop's own layer on top of chromeCSS, built on the same
// colour tokens so both follow the light or dark scheme together.
const pageCSS = `*{box-sizing:border-box}` +
	`body{font-family:system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;color:var(--text);background:#fff;line-height:1.5}` +
	`@media(prefers-color-scheme:dark){body{background:#121212}}` +
	`a{color:var(--accent)}` +
	`main h1{font-size:1.5rem;margin:0 0 .5rem}main h2{font-size:1.1rem;margin:2rem 0 .6rem}` +
	`.lede{color:var(--text-2);margin-top:0}.muted{color:var(--text-3)}` +
	`pre,code{font-family:var(--font-mono);font-size:.82rem;background:var(--bg-3);border-radius:4px}code{padding:.1rem .3rem}` +
	`pre{padding:.75rem;overflow-x:auto;border:1px solid var(--line)}pre code{padding:0;background:none}` +
	`.table-wrap{overflow-x:auto}` +
	`table{width:100%;border-collapse:collapse;margin-top:.5rem;font-variant-numeric:tabular-nums}` +
	`th,td{text-align:left;padding:.5rem .65rem;border-bottom:1px solid var(--line);font-size:.9rem}` +
	`thead th{font-size:.78rem;text-transform:uppercase;letter-spacing:.04em;color:var(--text-2)}` +
	`td.num,th.num{text-align:right;width:6rem}` +
	`.bar-cell{width:45%}.bar{height:.6rem;background:var(--accent);border-radius:3px;min-width:2px}` +
	`form.inline{display:inline;margin:0}` +
	`form.create{display:flex;gap:.5rem;flex-wrap:wrap;align-items:end;margin:1rem 0}` +
	`label{display:flex;flex-direction:column;font-size:.82rem;gap:.25rem;color:var(--text-2)}` +
	`input,button{font:inherit;padding:.4rem .65rem;border:1px solid var(--line-2);border-radius:6px;background:inherit;color:inherit}` +
	`input[type=text]{min-width:16rem}` +
	`button{cursor:pointer;background:var(--bg-3)}` +
	`button.primary{background:var(--accent);border-color:var(--accent);color:#fff}` +
	`button.danger{color:#b91c1c;border-color:#fca5a5}` +
	`@media(prefers-color-scheme:dark){button.primary{color:#0b0f17}button.danger{color:#fca5a5;border-color:#7f1d1d}}` +
	`.actions{display:flex;gap:.75rem;flex-wrap:wrap;align-items:flex-start;margin:1rem 0}` +
	`details summary{cursor:pointer;padding:.4rem 0}details p{margin:.4rem 0}` +
	`.notice{padding:.75rem 1rem;border:1px solid var(--line-2);border-left:4px solid var(--accent);background:var(--bg-3);border-radius:6px;margin:1rem 0}` +
	`.range{display:flex;gap:.75rem;font-size:.9rem}.range a[aria-current="page"]{font-weight:600;color:var(--text);text-decoration:none}`

// writeHead opens every page. Dashboard and error pages are noindex: only
// the landing and the privacy page describe the service to the public.
func writeHead(b *strings.Builder, title, description string, noindex bool) {
	b.WriteString(`<!doctype html><html lang="en"><head><meta charset="utf-8">` +
		`<meta name="viewport" content="width=device-width,initial-scale=1">` +
		`<meta name="color-scheme" content="light dark">` +
		`<meta name="theme-color" content="#ffffff" media="(prefers-color-scheme: light)">` +
		`<meta name="theme-color" content="#121212" media="(prefers-color-scheme: dark)">`)
	if noindex {
		b.WriteString(`<meta name="robots" content="noindex">`)
	}
	if description != "" {
		b.WriteString(`<meta name="description" content="` + html.EscapeString(description) + `">`)
	}
	b.WriteString(`<title>` + html.EscapeString(title) + `</title><style>` + chromeCSS + pageCSS + `</style></head><body>`)
}

func writeHTML(w http.ResponseWriter, status int, b *strings.Builder) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(b.String()))
}

// publicActions is the header of the public pages: the privacy page and the
// way in, which is the dashboard for a browser that already has a session.
func publicActions(r *http.Request) string {
	way := `<a href="/auth/login">Sign in</a>`
	if hasSessionCookie(r) {
		way = `<a href="/s/">Dashboard</a>`
	}
	return `<a href="/privacy/">Privacy</a>` + way
}

// dashboardActions is the header of the dashboard: who is signed in, the
// house links and the sign-out form.
func (h *Handler) dashboardActions(sess *auth.Session) string {
	var b strings.Builder
	b.WriteString(`<a href="/s/">Sites</a>`)
	if sess != nil && sess.Username != "" {
		b.WriteString(`<span class="muted">Signed in as <strong>` + html.EscapeString(sess.Username) + `</strong></span>`)
	}
	if h.cfg.FooterLinks {
		b.WriteString(`<a href="` + kcAccountURL + `">Your tools</a>`)
	}
	if isHTTPURL(h.cfg.AccountURL) {
		b.WriteString(`<a href="` + html.EscapeString(h.cfg.AccountURL) + `" rel="noopener noreferrer">Your account</a>`)
	}
	b.WriteString(`<form class="inline" method="post" action="/auth/logout"><button type="submit">Sign out</button></form>`)
	return b.String()
}

// dashboardPage wraps a dashboard body in the head, header and footer. The
// session is live (requireDashboardAccess checked it), so the other tools
// are linked with ?sso=1.
func (h *Handler) dashboardPage(w http.ResponseWriter, r *http.Request, status int, title, body string) {
	var b strings.Builder
	writeHead(&b, title+" — AnalyticsDrop", "", true)
	h.writeHeader(&b, true, `<a href="/" class="brand">AnalyticsDrop</a>`, h.dashboardActions(currentSession(r)))
	b.WriteString(`<main>` + body + `</main>`)
	h.writeFooter(&b)
	b.WriteString(`</body></html>`)
	writeHTML(w, status, &b)
}

func isHTTPURL(raw string) bool {
	return strings.HasPrefix(raw, "https://") || strings.HasPrefix(raw, "http://")
}

func wantsHTML(r *http.Request) bool {
	accept := r.Header.Get("Accept")
	return strings.Contains(accept, "text/html") && !strings.Contains(accept, "application/json")
}

// fail answers an error as a page to a browser and as JSON to anything else.
func (h *Handler) fail(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	if !wantsHTML(r) {
		writeError(w, status, code, message)
		return
	}
	back := `<a href="/">Back to the start</a>`
	if strings.HasPrefix(r.URL.Path, "/s/") {
		back = `<a href="/s/">Back to the sites</a>`
	}
	h.errorPage(w, r, status, sentence(message), back)
}

// errorPage is the HTML for every error a browser can reach.
func (h *Handler) errorPage(w http.ResponseWriter, r *http.Request, status int, message, extra string) {
	var b strings.Builder
	title := http.StatusText(status)
	writeHead(&b, title+" — AnalyticsDrop", "", true)
	h.writeHeader(&b, hasSessionCookie(r), `<a href="/" class="brand">AnalyticsDrop</a>`, publicActions(r))
	b.WriteString(`<main><h1>` + html.EscapeString(title) + `</h1><p>` + html.EscapeString(message) + `</p>`)
	if extra != "" {
		b.WriteString(`<p>` + extra + `</p>`)
	}
	b.WriteString(`</main>`)
	h.writeFooter(&b)
	b.WriteString(`</body></html>`)
	writeHTML(w, status, &b)
}

func (h *Handler) notFound(w http.ResponseWriter, r *http.Request) {
	h.fail(w, r, http.StatusNotFound, "not_found", "there is nothing at this address")
}

// sentence turns an API message ("no such site") into one for a page.
func sentence(message string) string {
	if message == "" {
		return ""
	}
	message = strings.ToUpper(message[:1]) + message[1:]
	if !strings.HasSuffix(message, ".") {
		message += "."
	}
	return message
}

func beaconTag(publicHost, siteID, key string) string {
	return html.EscapeString(`<script defer src="` + publicBaseURL(publicHost) + `/b.js" data-sid="` + siteID +
		`" data-key="` + key + `"></script>`)
}

func (h *Handler) index(w http.ResponseWriter, r *http.Request) {
	// Another KaiCorp Labs tool sent a signed-in visitor: go straight to the
	// dashboard, through sign-in when this browser has no session here yet.
	if r.URL.Query().Get("sso") == "1" && h.cfg.IsOIDCConfigured() {
		if session, err := h.auth.GetSession(r); err != nil || session == nil {
			http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/s/", http.StatusSeeOther)
		return
	}
	var b strings.Builder
	writeHead(&b, "AnalyticsDrop", "Cookieless web analytics: daily aggregates, no visitor identifiers.", false)
	h.writeHeader(&b, hasSessionCookie(r), `<h1 class="brand">AnalyticsDrop</h1>`, publicActions(r))
	b.WriteString(`<main>` +
		`<p class="lede">Cookieless web analytics. No visitor identifiers, no per-visit rows: only daily aggregate counts.</p>` +
		`<h2>Measure a site</h2>` +
		`<p>Create the site in the dashboard, then add its tag to every page:</p>` +
		`<pre><code>` + beaconTag(h.cfg.PublicHost, "SITE_ID", "WRITE_KEY") + `</code></pre>` +
		`<p>The script is under 1&nbsp;KB, sets no cookie and sends the path and the referring host. ` +
		`<a href="/privacy/">What is stored</a>.</p>` +
		`<h2>Dashboard</h2>` +
		`<p>The dashboard at <a href="/s/"><code>/s/</code></a> needs a sign-in.</p>` +
		`</main>`)
	h.writeFooter(&b)
	b.WriteString(`</body></html>`)
	writeHTML(w, http.StatusOK, &b)
}

func (h *Handler) privacy(w http.ResponseWriter, r *http.Request) {
	if wantsJSON(r) {
		writeJSON(w, http.StatusOK, map[string]any{
			"service":        "analyticsdrop",
			"aggregates":     []string{"site_id", "day", "path", "ref_host", "country", "views"},
			"retention_days": h.cfg.RetentionDays,
			"country_header": h.cfg.CountryHeader,
			"cookies":        false,
			"visitor_ids":    false,
		})
		return
	}
	country := "not collected on this server"
	if h.cfg.CountryHeader != "" {
		country = "two-letter country code from the edge header " + h.cfg.CountryHeader + ", or empty"
	}
	var b strings.Builder
	writeHead(&b, "Privacy — AnalyticsDrop", "What AnalyticsDrop stores about the visits it counts.", false)
	h.writeHeader(&b, hasSessionCookie(r), `<a href="/" class="brand">AnalyticsDrop</a>`, publicActions(r))
	b.WriteString(`<main><h1>Privacy</h1>` +
		`<p>AnalyticsDrop keeps daily aggregate counters and nothing else. It sets no cookie on visitors, ` +
		`does no fingerprinting and stores no network address or browser header of a visitor.</p>` +
		`<h2>What is stored</h2><div class="table-wrap"><table><thead><tr><th>Field</th><th>Content</th></tr></thead><tbody>` +
		`<tr><td><code>site_id</code></td><td>The measured site</td></tr>` +
		`<tr><td><code>day</code></td><td>UTC date (<code>YYYY-MM-DD</code>)</td></tr>` +
		`<tr><td><code>path</code></td><td>The page path, with tracking parameters removed</td></tr>` +
		`<tr><td><code>ref_host</code></td><td>Only the host of the referring page, without path or query</td></tr>` +
		`<tr><td><code>country</code></td><td>` + html.EscapeString(sentence(country)) + `</td></tr>` +
		`<tr><td><code>views</code></td><td>The count for that combination</td></tr>` +
		`</tbody></table></div>` +
		`<h2>Retention</h2>` +
		`<p>Aggregate counts are deleted after at most <strong>` + strconv.Itoa(h.cfg.RetentionDays) + ` days</strong>.</p>` +
		`<h2>The dashboard</h2>` +
		`<p>Signing in to the dashboard sets a session cookie for its operators. Visitors of measured sites never get one.</p>` +
		`</main>`)
	h.writeFooter(&b)
	b.WriteString(`</body></html>`)
	writeHTML(w, http.StatusOK, &b)
}

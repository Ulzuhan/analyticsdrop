package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/Ulzuhan/analyticsdrop/internal/auth"
	"github.com/Ulzuhan/analyticsdrop/internal/database"
)

type sessionKey struct{}

const baseCSS = `
:root{color-scheme:light dark;--bg:#fff;--fg:#111827;--muted:#6b7280;--border:#e5e7eb;--surface:#f9fafb;--accent:#2563eb;--danger:#dc2626}
@media (prefers-color-scheme:dark){:root{--bg:#0b0f17;--fg:#f3f4f6;--muted:#9ca3af;--border:#1f2937;--surface:#111827;--accent:#60a5fa;--danger:#f87171}}
*{box-sizing:border-box}
body{margin:0;padding:24px 16px;font-family:system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--fg);line-height:1.5}
main{max-width:860px;margin:0 auto}
nav{display:flex;flex-wrap:wrap;gap:12px;align-items:center;margin-bottom:24px;padding-bottom:12px;border-bottom:1px solid var(--border);font-size:14px}
nav form{margin:0;margin-left:auto}
footer{margin-top:36px;padding-top:14px;border-top:1px solid var(--border);font-size:13px;color:var(--muted)}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
h1{margin:0 0 8px;font-size:24px}
h2{margin:28px 0 10px;font-size:17px}
pre,code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px;background:var(--surface);border-radius:4px}
code{padding:2px 5px}
pre{padding:12px;overflow-x:auto;border:1px solid var(--border)}
table{width:100%;border-collapse:collapse;margin-top:8px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border);font-size:14px}
th{color:var(--muted);font-weight:600}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums;width:90px}
.bar-cell{width:45%}
.bar{height:10px;background:var(--accent);border-radius:3px;min-width:2px}
form.inline{display:flex;gap:8px;flex-wrap:wrap;margin:16px 0}
.actions{display:flex;gap:10px;flex-wrap:wrap;margin:16px 0}
.actions form{margin:0}
input[type=text]{padding:8px 10px;border:1px solid var(--border);border-radius:6px;background:var(--bg);color:var(--fg);min-width:240px}
button{padding:7px 14px;border:1px solid var(--border);border-radius:6px;background:var(--surface);color:var(--fg);cursor:pointer;font-size:13px}
button.primary{background:var(--accent);border-color:var(--accent);color:#fff}
button.danger{border-color:var(--danger);color:var(--danger)}
.warn{padding:12px;border:1px solid var(--border);border-left:4px solid var(--accent);background:var(--surface);border-radius:6px;margin:12px 0}
`

const logoutFormHTML = `<form method="post" action="/auth/logout"><button type="submit">Cerrar sesión</button></form>`

// requireDashboardAccess enforces a live OIDC session (plus admin rights in
// "admin" access mode, or RequiredGroup membership in "multi" access mode).
func (h *Handler) requireDashboardAccess(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session, err := h.auth.GetSession(r)
		if err != nil || session == nil {
			if strings.Contains(r.Header.Get("Accept"), "text/html") || r.URL.Query().Get("sso") == "1" {
				http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
				return
			}
			writeError(w, http.StatusUnauthorized, "unauthorized", "sign in at /auth/login")
			return
		}
		isAdmin := session.IsAdmin || h.cfg.IsAdmin(session.Username, session.Groups) || h.openAdmin()
		sessCopy := *session
		sessCopy.IsAdmin = isAdmin
		if !h.cfg.IsMultiTenant() && !isAdmin {
			writeError(w, http.StatusForbidden, "forbidden", "administration requires the admin group")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionKey{}, &sessCopy)))
	})
}

// openAdmin is the bootstrap rule in admin mode: with no admin group and no
// admin usernames configured, any authenticated user administers. Multi-tenant
// mode never promotes unconfigured users to global admins.
func (h *Handler) openAdmin() bool {
	return h.cfg.IsBootstrapAdmin()
}

func currentSession(r *http.Request) *auth.Session {
	s, _ := r.Context().Value(sessionKey{}).(*auth.Session)
	return s
}

func canAccessSite(sess *auth.Session, s *database.Site) bool {
	if sess == nil || s == nil {
		return false
	}
	if sess.IsAdmin {
		return true
	}
	return sess.UserID != "" && s.OwnerSub == sess.UserID
}

func wantsJSON(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "application/json")
}

func (h *Handler) navLinksHTML() string {
	account := ""
	if h.cfg.AccountURL != "" {
		account = fmt.Sprintf(`<a href="%s">Cuenta</a>`, html.EscapeString(h.cfg.AccountURL))
	}
	return `<a href="/privacy/">Privacidad</a>` + account
}

func (h *Handler) sitesList(w http.ResponseWriter, r *http.Request) {
	sess := currentSession(r)
	var sites []*database.Site
	var err error
	if sess != nil && (sess.IsAdmin || !h.cfg.IsMultiTenant()) {
		sites, err = database.ListSites(h.db)
	} else if sess != nil {
		sites, err = database.ListSitesByOwner(h.db, sess.UserID)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "could not list sites")
		return
	}
	if wantsJSON(r) {
		if sites == nil {
			sites = []*database.Site{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"sites": sites})
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<!doctype html><html lang="es"><head><meta charset="utf-8">`+
		`<meta name="viewport" content="width=device-width,initial-scale=1">`+
		`<title>Sites — AnalyticsDrop</title><style>%s</style></head><body><main>`+
		`<nav><a href="/">Inicio</a>%s%s</nav>`+
		`<h1>Sites</h1>`+
		`<form class="inline" method="post" action="/s/">`+
		`<input type="text" name="domain" placeholder="example.com" required>`+
		`<button class="primary" type="submit">Crear sitio</button></form>`,
		baseCSS, h.navLinksHTML(), logoutFormHTML)
	if len(sites) == 0 {
		b.WriteString(`<p>Sin sitios todavía.</p>`)
	} else {
		b.WriteString(`<table><thead><tr><th>Dominio</th><th>ID</th><th>Detalle</th></tr></thead><tbody>`)
		for _, s := range sites {
			fmt.Fprintf(&b, `<tr><td>%s</td><td><code>%s</code></td><td><a href="/s/%s">ver</a></td></tr>`,
				html.EscapeString(s.Domain), html.EscapeString(s.ID), html.EscapeString(s.ID))
		}
		b.WriteString(`</tbody></table>`)
	}
	fmt.Fprintf(&b, `%s</main></body></html>`, h.footerHTML())
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(b.String()))
}

type siteInput struct {
	Domain string `json:"domain"`
}

func (h *Handler) renderKeyResultHTML(w http.ResponseWriter, status int, title string, s *database.Site, key string) {
	beaconURL := html.EscapeString(publicBaseURL(h.cfg.PublicHost) + "/b.js")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `<!doctype html><html lang="es"><head><meta charset="utf-8">`+
		`<meta name="viewport" content="width=device-width,initial-scale=1">`+
		`<title>%s — AnalyticsDrop</title><style>%s</style></head><body><main>`+
		`<nav><a href="/s/">← Sitios</a><a href="/s/%s">Ver detalle</a>%s%s</nav>`+
		`<h1>%s</h1>`+
		`<div class="warn"><strong>Write key (se muestra una sola vez):</strong><br><code>%s</code></div>`+
		`<h2>Snippet</h2>`+
		`<pre>&lt;script defer src="%s" data-sid="%s" data-key="%s"&gt;&lt;/script&gt;</pre>`+
		`%s</main></body></html>`,
		html.EscapeString(title), baseCSS, html.EscapeString(s.ID), h.navLinksHTML(), logoutFormHTML,
		html.EscapeString(s.Domain), html.EscapeString(key), beaconURL,
		html.EscapeString(s.ID), html.EscapeString(key), h.footerHTML())
}

// sitesCreate mints a site and shows its write key exactly once. There
// is no recovery: lose it and rotate the key or replace the site.
func (h *Handler) sitesCreate(w http.ResponseWriter, r *http.Request) {
	var in siteInput
	isForm := strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/x-www-form-urlencoded")
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if isForm {
		if err := r.ParseForm(); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid form body")
			return
		}
		in.Domain = r.PostForm.Get("domain")
	} else {
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
			return
		}
	}
	sess := currentSession(r)
	createdBy := ""
	ownerSub := ""
	if sess != nil {
		createdBy = sess.Username
		ownerSub = sess.UserID
		if !sess.IsAdmin {
			count, err := database.CountSitesByOwner(h.db, ownerSub)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "internal", "could not verify site quota")
				return
			}
			if count >= h.cfg.MaxSitesPerUser {
				writeError(w, http.StatusForbidden, "site_limit_reached", "maximum number of sites per user reached")
				return
			}
		}
	}
	s, key, err := database.CreateSiteWithOwner(h.db, in.Domain, ownerSub, createdBy, h.cfg.SiteKeyPepper, 0)
	if err != nil {
		switch {
		case strings.Contains(err.Error(), "UNIQUE constraint failed"):
			writeError(w, http.StatusConflict, "domain_exists", "a site with that domain already exists")
		case errors.Is(err, database.ErrInvalidDomain):
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "internal", "could not create site")
		}
		return
	}
	if isForm {
		h.renderKeyResultHTML(w, http.StatusCreated, "Sitio creado", s, key)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{
		"id": s.ID, "domain": s.Domain, "write_key": key,
		"note": "the write key is shown once and never stored; lose it and no new views can be recorded",
	})
}

func (h *Handler) sitesDetail(w http.ResponseWriter, r *http.Request) {
	sess := currentSession(r)
	s, err := database.GetSite(h.db, chi.URLParam(r, "id"))
	if err == sql.ErrNoRows || (err == nil && !canAccessSite(sess, s)) {
		writeError(w, http.StatusNotFound, "not_found", "no such site")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "could not read site")
		return
	}
	days := 30
	switch r.URL.Query().Get("from") {
	case "7":
		days = 7
	case "90":
		days = 90
	}
	st, err := database.Stats(h.db, s.ID, days, time.Now())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "could not read stats")
		return
	}
	if wantsJSON(r) {
		writeJSON(w, http.StatusOK, map[string]any{
			"site":  s,
			"days":  days,
			"stats": st,
		})
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<!doctype html><html lang="es"><head><meta charset="utf-8">`+
		`<meta name="viewport" content="width=device-width,initial-scale=1">`+
		`<title>%s — AnalyticsDrop</title><style>%s</style></head><body><main>`+
		`<nav><a href="/s/">← Sitios</a><span>Rango: <a href="?from=7">7d</a> · <a href="?from=30">30d</a> · <a href="?from=90">90d</a></span>%s%s</nav>`+
		`<h1>%s</h1><p>%d visitas (últimos %d días)</p>`+
		`<div class="actions">`+
		`<form method="post" action="/s/%s/rotate-key"><button type="submit">Rotar write key</button></form>`+
		`<form method="post" action="/s/%s/delete"><button class="danger" type="submit">Eliminar sitio</button></form>`+
		`</div>`,
		html.EscapeString(s.Domain), baseCSS, h.navLinksHTML(), logoutFormHTML,
		html.EscapeString(s.Domain), st.Total, days,
		html.EscapeString(s.ID), html.EscapeString(s.ID))
	renderRows := func(title string, rows []database.StatRow, emptyLabel string) {
		fmt.Fprintf(&b, `<h2>%s</h2>`, html.EscapeString(title))
		if len(rows) == 0 {
			b.WriteString(`<p>Sin datos todavía.</p>`)
			return
		}
		b.WriteString(`<table><thead><tr><th></th><th class="num">Visitas</th></tr></thead><tbody>`)
		for _, row := range rows {
			label := row.Label
			if label == "" {
				label = emptyLabel
			}
			fmt.Fprintf(&b, `<tr><td><code>%s</code></td><td class="num">%d</td></tr>`,
				html.EscapeString(label), row.Views)
		}
		b.WriteString(`</tbody></table>`)
	}
	renderRows("Páginas", st.TopPaths, "(desconocido)")
	renderRows("Orígenes", st.TopRefs, "(directo)")
	renderRows("Países", st.TopCountries, "(sin resolver)")
	maxViews := 0
	for _, d := range st.Series {
		if d.Views > maxViews {
			maxViews = d.Views
		}
	}
	b.WriteString(`<h2>Por día</h2><table><thead><tr><th>Día</th><th class="num">Visitas</th><th class="bar-cell"></th></tr></thead><tbody>`)
	for _, d := range st.Series {
		barHTML := ""
		if maxViews > 0 && d.Views > 0 {
			pct := (d.Views * 100) / maxViews
			if pct < 2 {
				pct = 2
			}
			barHTML = fmt.Sprintf(`<div class="bar" style="width:%d%%"></div>`, pct)
		}
		fmt.Fprintf(&b, `<tr><td>%s</td><td class="num">%d</td><td class="bar-cell">%s</td></tr>`,
			html.EscapeString(d.Day), d.Views, barHTML)
	}
	fmt.Fprintf(&b, `</tbody></table>%s</main></body></html>`, h.footerHTML())
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(b.String()))
}

func (h *Handler) sitesRotateKey(w http.ResponseWriter, r *http.Request) {
	sess := currentSession(r)
	id := chi.URLParam(r, "id")
	s, err := database.GetSite(h.db, id)
	if err == sql.ErrNoRows || (err == nil && !canAccessSite(sess, s)) {
		writeError(w, http.StatusNotFound, "not_found", "no such site")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "could not read site")
		return
	}
	newKey, err := database.RotateSiteKey(h.db, s.ID, h.cfg.SiteKeyPepper)
	if err == sql.ErrNoRows {
		writeError(w, http.StatusNotFound, "not_found", "no such site")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "could not rotate write key")
		return
	}
	if h.keyCache != nil {
		h.keyCache.EvictSite(s.ID)
	}
	if !wantsJSON(r) && strings.Contains(r.Header.Get("Accept"), "text/html") {
		h.renderKeyResultHTML(w, http.StatusOK, "Write key rotada", s, newKey)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"id": s.ID, "domain": s.Domain, "write_key": newKey,
		"note": "the write key is shown once and never stored; the previous key is now invalid",
	})
}

func (h *Handler) evictDeletedSite(id string) {
	if h.keyCache != nil {
		h.keyCache.EvictSite(id)
	}
	if h.flusher != nil {
		h.flusher.EvictSite(id)
	}
	if h.lim != nil {
		h.lim.Evict(id)
	}
}

func (h *Handler) deleteSiteAuthorized(w http.ResponseWriter, r *http.Request) (string, bool) {
	sess := currentSession(r)
	id := chi.URLParam(r, "id")
	s, err := database.GetSite(h.db, id)
	if err == sql.ErrNoRows || (err == nil && !canAccessSite(sess, s)) {
		writeError(w, http.StatusNotFound, "not_found", "no such site")
		return "", false
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "could not read site")
		return "", false
	}
	if err := database.DeleteSite(h.db, id); err == sql.ErrNoRows {
		writeError(w, http.StatusNotFound, "not_found", "no such site")
		return "", false
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "could not delete site")
		return "", false
	}
	h.evictDeletedSite(id)
	return id, true
}

func (h *Handler) sitesDelete(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.deleteSiteAuthorized(w, r); !ok {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) sitesDeleteForm(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.deleteSiteAuthorized(w, r); !ok {
		return
	}
	http.Redirect(w, r, "/s/", http.StatusSeeOther)
}

func (h *Handler) sitesDeleteByOwner(w http.ResponseWriter, r *http.Request) {
	sess := currentSession(r)
	if sess == nil || !sess.IsAdmin {
		writeError(w, http.StatusForbidden, "forbidden", "administration requires the admin group")
		return
	}
	sub := chi.URLParam(r, "sub")
	if sub == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "owner subject is required")
		return
	}
	ids, err := database.DeleteSitesByOwner(h.db, sub)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "could not delete owner sites")
		return
	}
	for _, id := range ids {
		h.evictDeletedSite(id)
	}
	writeJSON(w, http.StatusOK, map[string]int{"deleted": len(ids)})
}

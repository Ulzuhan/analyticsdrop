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
			if wantsHTML(r) {
				h.errorPage(w, r, http.StatusForbidden,
					"You are signed in as "+session.Username+", and that account is not one of this dashboard's administrators.",
					`<form class="inline" method="post" action="/auth/logout"><button type="submit">Sign out</button></form> to use another account.`)
				return
			}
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
		h.fail(w, r, http.StatusInternalServerError, "internal", "could not list sites")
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
	b.WriteString(`<h1>Sites</h1>` +
		`<form class="create" method="post" action="/s/"><label>Domain<input type="text" name="domain" placeholder="example.com" required></label>` +
		`<button class="primary" type="submit">Create site</button></form>`)
	if len(sites) == 0 {
		b.WriteString(`<p class="muted">No sites yet.</p>`)
	} else {
		b.WriteString(`<div class="table-wrap"><table><thead><tr><th>Domain</th><th>Site ID</th></tr></thead><tbody>`)
		for _, s := range sites {
			fmt.Fprintf(&b, `<tr><td><a href="/s/%s">%s</a></td><td><code>%s</code></td></tr>`,
				html.EscapeString(s.ID), html.EscapeString(s.Domain), html.EscapeString(s.ID))
		}
		b.WriteString(`</tbody></table></div>`)
	}
	h.dashboardPage(w, r, http.StatusOK, "Sites", b.String())
}

type siteInput struct {
	Domain string `json:"domain"`
}

// renderKeyResultHTML shows a write key the only time it exists in clear.
func (h *Handler) renderKeyResultHTML(w http.ResponseWriter, r *http.Request, status int, title string, s *database.Site, key string) {
	body := `<h1>` + html.EscapeString(title) + `</h1>` +
		`<p class="lede">` + html.EscapeString(s.Domain) + ` · <code>` + html.EscapeString(s.ID) + `</code></p>` +
		`<div class="notice"><strong>Write key, shown only now:</strong><br><code>` + html.EscapeString(key) + `</code><br>` +
		`It is never stored in clear. If you lose it, rotate the key and update the tag.</div>` +
		`<h2>Tag for every page of the site</h2>` +
		`<pre><code>` + beaconTag(h.cfg.PublicHost, s.ID, key) + `</code></pre>` +
		`<p><a href="/s/` + html.EscapeString(s.ID) + `">Open the site's numbers</a></p>`
	h.dashboardPage(w, r, status, title, body)
}

// sitesCreate mints a site and shows its write key exactly once. There
// is no recovery: lose it and rotate the key or replace the site.
func (h *Handler) sitesCreate(w http.ResponseWriter, r *http.Request) {
	var in siteInput
	isForm := strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/x-www-form-urlencoded")
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if isForm {
		if err := r.ParseForm(); err != nil {
			h.fail(w, r, http.StatusBadRequest, "bad_request", "invalid form body")
			return
		}
		in.Domain = r.PostForm.Get("domain")
	} else {
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			h.fail(w, r, http.StatusBadRequest, "bad_request", "invalid JSON body")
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
				h.fail(w, r, http.StatusInternalServerError, "internal", "could not verify site quota")
				return
			}
			if count >= h.cfg.MaxSitesPerUser {
				h.fail(w, r, http.StatusForbidden, "site_limit_reached", "maximum number of sites per user reached")
				return
			}
		}
	}
	s, key, err := database.CreateSiteWithOwner(h.db, in.Domain, ownerSub, createdBy, h.cfg.SiteKeyPepper, 0)
	if err != nil {
		switch {
		case strings.Contains(err.Error(), "UNIQUE constraint failed"):
			h.fail(w, r, http.StatusConflict, "domain_exists", "a site with that domain already exists")
		case errors.Is(err, database.ErrInvalidDomain):
			h.fail(w, r, http.StatusBadRequest, "bad_request", err.Error())
		default:
			h.fail(w, r, http.StatusInternalServerError, "internal", "could not create site")
		}
		return
	}
	if isForm {
		h.renderKeyResultHTML(w, r, http.StatusCreated, "Site created", s, key)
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
		h.fail(w, r, http.StatusNotFound, "not_found", "no such site")
		return
	}
	if err != nil {
		h.fail(w, r, http.StatusInternalServerError, "internal", "could not read site")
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
		h.fail(w, r, http.StatusInternalServerError, "internal", "could not read stats")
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
	id := html.EscapeString(s.ID)
	b.WriteString(`<h1>` + html.EscapeString(s.Domain) + `</h1>`)
	fmt.Fprintf(&b, `<p class="lede">%d views in the last %d days · <code>%s</code></p>`, st.Total, days, id)
	b.WriteString(`<nav class="range" aria-label="Period">`)
	for _, d := range []int{7, 30, 90} {
		current := ""
		if d == days {
			current = ` aria-current="page"`
		}
		fmt.Fprintf(&b, `<a href="?from=%d"%s>%d days</a>`, d, current, d)
	}
	b.WriteString(`</nav>`)
	renderRows := func(title, column string, rows []database.StatRow, emptyLabel string) {
		b.WriteString(`<h2>` + html.EscapeString(title) + `</h2>`)
		if len(rows) == 0 {
			b.WriteString(`<p class="muted">No data yet.</p>`)
			return
		}
		b.WriteString(`<div class="table-wrap"><table><thead><tr><th>` + column + `</th><th class="num">Views</th></tr></thead><tbody>`)
		for _, row := range rows {
			label := row.Label
			if label == "" {
				label = emptyLabel
			}
			fmt.Fprintf(&b, `<tr><td><code>%s</code></td><td class="num">%d</td></tr>`,
				html.EscapeString(label), row.Views)
		}
		b.WriteString(`</tbody></table></div>`)
	}
	renderRows("Pages", "Path", st.TopPaths, "(unknown)")
	renderRows("Referrers", "Host", st.TopRefs, "(direct)")
	renderRows("Countries", "Country", st.TopCountries, "(unknown)")
	maxViews := 0
	for _, d := range st.Series {
		if d.Views > maxViews {
			maxViews = d.Views
		}
	}
	b.WriteString(`<h2>By day</h2><div class="table-wrap"><table><thead><tr><th>Day</th><th class="num">Views</th><th class="bar-cell"><span class="muted">Share of the busiest day</span></th></tr></thead><tbody>`)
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
	b.WriteString(`</tbody></table></div>`)
	b.WriteString(`<h2>Manage</h2><div class="actions">` +
		`<form method="post" action="/s/` + id + `/rotate-key"><button type="submit">Rotate the write key</button></form>` +
		`<details><summary>Delete the site…</summary><p>This deletes the site and all its counts. It cannot be undone.</p>` +
		`<form method="post" action="/s/` + id + `/delete"><button class="danger" type="submit">Delete for good</button></form></details>` +
		`</div>`)
	h.dashboardPage(w, r, http.StatusOK, s.Domain, b.String())
}

func (h *Handler) sitesRotateKey(w http.ResponseWriter, r *http.Request) {
	sess := currentSession(r)
	id := chi.URLParam(r, "id")
	s, err := database.GetSite(h.db, id)
	if err == sql.ErrNoRows || (err == nil && !canAccessSite(sess, s)) {
		h.fail(w, r, http.StatusNotFound, "not_found", "no such site")
		return
	}
	if err != nil {
		h.fail(w, r, http.StatusInternalServerError, "internal", "could not read site")
		return
	}
	newKey, err := database.RotateSiteKey(h.db, s.ID, h.cfg.SiteKeyPepper)
	if err == sql.ErrNoRows {
		h.fail(w, r, http.StatusNotFound, "not_found", "no such site")
		return
	}
	if err != nil {
		h.fail(w, r, http.StatusInternalServerError, "internal", "could not rotate write key")
		return
	}
	if h.keyCache != nil {
		h.keyCache.EvictSite(s.ID)
	}
	if !wantsJSON(r) && strings.Contains(r.Header.Get("Accept"), "text/html") {
		h.renderKeyResultHTML(w, r, http.StatusOK, "Write key rotated", s, newKey)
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
		h.fail(w, r, http.StatusNotFound, "not_found", "no such site")
		return "", false
	}
	if err != nil {
		h.fail(w, r, http.StatusInternalServerError, "internal", "could not read site")
		return "", false
	}
	if err := database.DeleteSite(h.db, id); err == sql.ErrNoRows {
		h.fail(w, r, http.StatusNotFound, "not_found", "no such site")
		return "", false
	} else if err != nil {
		h.fail(w, r, http.StatusInternalServerError, "internal", "could not delete site")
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
		h.fail(w, r, http.StatusForbidden, "forbidden", "administration requires the admin group")
		return
	}
	sub := chi.URLParam(r, "sub")
	if sub == "" {
		h.fail(w, r, http.StatusBadRequest, "bad_request", "owner subject is required")
		return
	}
	ids, err := database.DeleteSitesByOwner(h.db, sub)
	if err != nil {
		h.fail(w, r, http.StatusInternalServerError, "internal", "could not delete owner sites")
		return
	}
	for _, id := range ids {
		h.evictDeletedSite(id)
	}
	writeJSON(w, http.StatusOK, map[string]int{"deleted": len(ids)})
}

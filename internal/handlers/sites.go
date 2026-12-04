package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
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

// requireAdmin enforces a live OIDC session plus administration rights.
// Unauthenticated browsers go to /auth/login; API callers get 401 JSON.
// Administration means the provider's admin group (or the username
// fallback) — except on a fresh install with neither configured, where
// any authenticated user administers so the first operator is never
// locked out. Set an admin group as soon as there are two people.
func (h *Handler) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session, err := h.auth.GetSession(r)
		if err != nil || session == nil {
			if strings.Contains(r.Header.Get("Accept"), "text/html") {
				http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
				return
			}
			writeError(w, http.StatusUnauthorized, "unauthorized", "sign in at /auth/login")
			return
		}
		if !h.cfg.IsAdmin(session.Username, session.Groups) && !h.openAdmin() {
			writeError(w, http.StatusForbidden, "forbidden", "administration requires the admin group")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionKey{}, session)))
	})
}

// openAdmin is the bootstrap rule: with no admin group and no admin
// usernames configured, any authenticated user administers. It exists so
// a fresh install cannot lock out its first operator, and it must be
// closed by configuring an admin group the moment the install is shared.
func (h *Handler) openAdmin() bool {
	return h.cfg.IsBootstrapAdmin()
}

func currentSession(r *http.Request) *auth.Session {
	s, _ := r.Context().Value(sessionKey{}).(*auth.Session)
	return s
}

func (h *Handler) sitesList(w http.ResponseWriter, _ *http.Request) {
	sites, err := database.ListSites(h.db)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "could not list sites")
		return
	}
	var b strings.Builder
	b.WriteString(`<!doctype html><html lang="es"><head><meta charset="utf-8">` +
		`<meta name="viewport" content="width=device-width,initial-scale=1">` +
		`<title>Sites — AnalyticsDrop</title></head><body>` +
		`<nav><a href="/">Inicio</a> | <a href="/auth/logout">Cerrar sesión</a></nav>` +
		`<h1>Sites</h1>`)
	if len(sites) == 0 {
		b.WriteString(`<p>Sin sitios. Crea uno con <code>POST /s/ {"domain":"example.com"}</code>.</p>`)
	} else {
		b.WriteString(`<table><thead><tr><th>Dominio</th><th>ID</th><th>Detalle</th></tr></thead><tbody>`)
		for _, s := range sites {
			fmt.Fprintf(&b, `<tr><td>%s</td><td><code>%s</code></td><td><a href="/s/%s">ver</a></td></tr>`,
				html.EscapeString(s.Domain), html.EscapeString(s.ID), html.EscapeString(s.ID))
		}
		b.WriteString(`</tbody></table>`)
	}
	b.WriteString(`</body></html>`)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(b.String()))
}

type siteInput struct {
	Domain string `json:"domain"`
}

// sitesCreate mints a site and shows its write key exactly once. There
// is no recovery: lose it and the site keeps counting nothing until a
// new site (and key) replaces it.
func (h *Handler) sitesCreate(w http.ResponseWriter, r *http.Request) {
	var in siteInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	createdBy := ""
	if sess := currentSession(r); sess != nil && sess.Username != "" {
		createdBy = sess.Username
	}
	s, key, err := database.CreateSite(h.db, in.Domain, createdBy, h.cfg.SiteKeyPepper)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			writeError(w, http.StatusConflict, "domain_exists", "a site with that domain already exists")
			return
		}
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{
		"id": s.ID, "domain": s.Domain, "write_key": key,
		"note": "the write key is shown once and never stored; lose it and no new views can be recorded",
	})
}

func (h *Handler) sitesDetail(w http.ResponseWriter, r *http.Request) {
	s, err := database.GetSite(h.db, chi.URLParam(r, "id"))
	if err == sql.ErrNoRows {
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
	var b strings.Builder
	fmt.Fprintf(&b, `<!doctype html><html lang="es"><head><meta charset="utf-8">`+
		`<meta name="viewport" content="width=device-width,initial-scale=1">`+
		`<title>%s — AnalyticsDrop</title></head><body>`+
		`<nav><a href="/s/">← Sitios</a> | Rango: <a href="?from=7">7d</a> · <a href="?from=30">30d</a> · <a href="?from=90">90d</a> | <a href="/auth/logout">Cerrar sesión</a></nav>`+
		`<h1>%s</h1><p>%d visitas (últimos %d días)</p>`,
		html.EscapeString(s.Domain), html.EscapeString(s.Domain), st.Total, days)
	renderRows := func(title string, rows []database.StatRow, emptyLabel string) {
		fmt.Fprintf(&b, `<h2>%s</h2>`, html.EscapeString(title))
		if len(rows) == 0 {
			b.WriteString(`<p>Sin datos todavía.</p>`)
			return
		}
		b.WriteString(`<table><thead><tr><th></th><th>Visitas</th></tr></thead><tbody>`)
		for _, row := range rows {
			label := row.Label
			if label == "" {
				label = emptyLabel
			}
			fmt.Fprintf(&b, `<tr><td><code>%s</code></td><td>%d</td></tr>`,
				html.EscapeString(label), row.Views)
		}
		b.WriteString(`</tbody></table>`)
	}
	renderRows("Páginas", st.TopPaths, "(desconocido)")
	renderRows("Orígenes", st.TopRefs, "(directo)")
	renderRows("Países", st.TopCountries, "(sin resolver)")
	b.WriteString(`<h2>Por día</h2><table><thead><tr><th>Día</th><th>Visitas</th></tr></thead><tbody>`)
	for _, d := range st.Series {
		fmt.Fprintf(&b, `<tr><td>%s</td><td>%d</td></tr>`, html.EscapeString(d.Day), d.Views)
	}
	b.WriteString(`</tbody></table></body></html>`)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(b.String()))
}

func (h *Handler) sitesDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := database.DeleteSite(h.db, id); err == sql.ErrNoRows {
		writeError(w, http.StatusNotFound, "not_found", "no such site")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "could not delete site")
		return
	}
	if h.keyCache != nil {
		h.keyCache.EvictSite(id)
	}
	if h.flusher != nil {
		h.flusher.EvictSite(id)
	}
	w.WriteHeader(http.StatusNoContent)
}

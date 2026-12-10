package handlers

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/Ulzuhan/analyticsdrop/internal/auth"
	"github.com/Ulzuhan/analyticsdrop/internal/config"
	"github.com/Ulzuhan/analyticsdrop/internal/database"
	"github.com/Ulzuhan/analyticsdrop/internal/services"
)

// Privacy invariant, enforced by code review and CI grep:
// this package MUST NOT read visitor network identifiers
// (client address headers or client software headers) for storage.
// Ingest is keyed by site write key only. A per-visitor limiter would
// break the promise, so the budget sits on the key instead.

type Handler struct {
	cfg      *config.Config
	db       *database.DB
	lim      *services.Limiter
	auth     *auth.AuthService
	flusher  *services.BatchFlusher
	keyCache *services.KeyCache
}

func NewRouter(cfg *config.Config, db *database.DB, authService *auth.AuthService, flusher *services.BatchFlusher, keyCache *services.KeyCache) http.Handler {
	h := &Handler{
		cfg:      cfg,
		db:       db,
		lim:      services.NewLimiter(cfg.RateLimitPerMin),
		auth:     authService,
		flusher:  flusher,
		keyCache: keyCache,
	}
	ah := NewAuthHandler(cfg, authService)
	csrf := http.NewCrossOriginProtection()

	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	r.Use(securityHeaders(cfg))
	r.Use(noStore)
	r.Use(redirectTrailingSlash)

	r.Get("/healthz", h.healthz)
	r.Get("/readyz", h.readyz)
	r.Get("/privacy/", h.privacy)
	r.Get("/", h.index)
	r.Get("/b.js", h.beacon)
	r.With(corsIngest).Post("/a/e", h.ingest)
	r.With(corsIngest).Options("/a/e", func(w http.ResponseWriter, r *http.Request) {})

	r.Get("/auth/login", ah.Login)
	r.Get("/auth/callback", ah.Callback)
	r.With(csrf.Handler).Post("/auth/logout", ah.Logout)
	r.Get("/auth/me", ah.Me)

	r.Route("/s", func(r chi.Router) {
		r.Use(csrf.Handler)
		r.Use(h.requireDashboardAccess)
		r.Get("/", h.sitesList)
		r.Post("/", h.sitesCreate)
		r.Delete("/owner/{sub}", h.sitesDeleteByOwner)
		r.Get("/{id}", h.sitesDetail)
		r.Delete("/{id}", h.sitesDelete)
		r.Post("/{id}/delete", h.sitesDeleteForm)
		r.Post("/{id}/rotate-key", h.sitesRotateKey)
	})

	r.Post("/api/auth/backchannel-logout", ah.BackchannelLogout)

	return r
}

func redirectTrailingSlash(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && (r.URL.Path == "/s" || r.URL.Path == "/privacy") {
			target := r.URL.Path + "/"
			if r.URL.RawQuery != "" {
				target += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, target, http.StatusMovedPermanently)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func securityHeaders(cfg *config.Config) func(http.Handler) http.Handler {
	csp := "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; form-action " + formAction(cfg) +
		"; frame-ancestors 'none'; base-uri 'none'"
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("X-Frame-Options", "DENY")
			if r.URL.Path != "/b.js" {
				w.Header().Set("Content-Security-Policy", csp)
			}
			next.ServeHTTP(w, r)
		})
	}
}

// formAction allows the provider's origin besides our own: a form posted
// after the session expired is redirected to sign in, and browsers apply
// form-action to every hop of that redirect.
func formAction(cfg *config.Config) string {
	sources := "'self'"
	if cfg.IsOIDCConfigured() {
		if u, err := url.Parse(cfg.OIDCIssuerURL); err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" {
			sources += " " + u.Scheme + "://" + u.Host
		}
	}
	return sources
}

func corsIngest(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-Write-Key")
		w.Header().Set("Access-Control-Max-Age", "86400")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]string{"code": code, "message": message})
}

func publicBaseURL(publicHost string) string {
	host := strings.TrimSpace(strings.TrimRight(publicHost, "/"))
	if host == "" {
		host = "localhost:3469"
	}
	if strings.HasPrefix(host, "http://") || strings.HasPrefix(host, "https://") {
		return host
	}
	lower := strings.ToLower(host)
	if strings.HasPrefix(lower, "localhost") || strings.HasPrefix(lower, "127.0.0.1") ||
		strings.HasPrefix(lower, "::1") || strings.HasPrefix(lower, "[::1]") {
		return "http://" + host
	}
	return "https://" + host
}

func (h *Handler) healthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "service": "analyticsdrop"})
}

func (h *Handler) readyz(w http.ResponseWriter, _ *http.Request) {
	if err := database.CheckReadOnly(h.db); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"status": "not_ready", "service": "analyticsdrop", "sqlite": "unavailable",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "ready", "service": "analyticsdrop", "sqlite": "ready",
	})
}

func (h *Handler) privacy(w http.ResponseWriter, r *http.Request) {
	countryStatus := "desactivado"
	if h.cfg.CountryHeader != "" {
		countryStatus = "cabecera perimetral ISO-2 (" + h.cfg.CountryHeader + ")"
	}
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
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprintf(w, `<!doctype html><html lang="es"><head><meta charset="utf-8">`+
		`<meta name="viewport" content="width=device-width,initial-scale=1">`+
		`<title>Privacidad — AnalyticsDrop</title><style>%s</style></head><body><main>`+
		`<nav><a href="/">Inicio</a><a href="/s/">Panel</a></nav>`+
		`<h1>Privacidad</h1>`+
		`<p>AnalyticsDrop almacena únicamente contadores agregados diarios. No usa cookies de visitante, no realiza fingerprinting ni guarda direcciones de red o cabeceras del navegador del visitante.</p>`+
		`<h2>Esquema almacenado</h2>`+
		`<ul>`+
		`<li><code>site_id</code>: identificador del sitio</li>`+
		`<li><code>day</code>: fecha UTC (<code>YYYY-MM-DD</code>)</li>`+
		`<li><code>path</code>: ruta normalizada (parámetros de seguimiento eliminados)</li>`+
		`<li><code>ref_host</code>: únicamente el host de origen (sin ruta ni consulta)</li>`+
		`<li><code>country</code>: %s</li>`+
		`<li><code>views</code>: contador acumulado</li>`+
		`</ul>`+
		`<h2>Retención</h2>`+
		`<p>Las celdas agregadas se eliminan automáticamente pasado un máximo de <strong>%d días</strong>.</p>`+
		`%s</main></body></html>`,
		baseCSS, html.EscapeString(countryStatus), h.cfg.RetentionDays, h.footerHTML())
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
	beaconURL := html.EscapeString(publicBaseURL(h.cfg.PublicHost) + "/b.js")
	accountLink := ""
	if h.cfg.AccountURL != "" {
		accountLink = fmt.Sprintf(` <a href="%s">Cuenta</a>`, html.EscapeString(h.cfg.AccountURL))
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprintf(w, `<!doctype html><html lang="es"><head><meta charset="utf-8">`+
		`<meta name="viewport" content="width=device-width,initial-scale=1">`+
		`<title>AnalyticsDrop</title>`+
		`<style>%s</style></head><body><main>`+
		`<nav><a href="/s/">Panel</a><a href="/privacy/">Privacidad</a>%s</nav>`+
		`<h1>AnalyticsDrop</h1>`+
		`<p>Analítica sin cookies ni identificadores de visitante. Solo agregados.</p>`+
		`<h2>Medir un sitio</h2>`+
		`<pre>&lt;script defer src="%s" data-sid="&lt;site-id&gt;" data-key="&lt;write-key&gt;"&gt;&lt;/script&gt;</pre>`+
		`<p>El panel vive en <a href="/s/"><code>/s/</code></a> (requiere sesión).</p>`+
		`%s</main></body></html>`, baseCSS, accountLink, beaconURL, h.footerHTML())
}

func (h *Handler) footerHTML() string {
	if !h.cfg.FooterLinks {
		return ""
	}
	account := ""
	if h.cfg.AccountURL != "" {
		account = fmt.Sprintf(` · <a href="%s">Account</a>`, html.EscapeString(h.cfg.AccountURL))
	}
	return fmt.Sprintf(`<footer><a href="https://kaicorplabs.com">KaiCorp Labs</a> · <a href="/privacy/">Privacidad</a>%s</footer>`, account)
}

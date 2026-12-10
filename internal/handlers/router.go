package handlers

import (
	"encoding/json"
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

	r.NotFound(h.notFound)
	r.Get("/healthz", h.healthz)
	r.Get("/static/kaicorp-mark.png", h.kaicorpMark)
	r.Head("/static/kaicorp-mark.png", h.kaicorpMark)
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

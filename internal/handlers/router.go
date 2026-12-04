package handlers

import (
	"encoding/json"
	"net/http"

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
	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	r.Use(noStore)

	r.Get("/healthz", h.healthz)
	r.Get("/", h.index)
	r.Get("/b.js", h.beacon)
	r.With(corsIngest).Post("/a/e", h.ingest)
	r.With(corsIngest).Options("/a/e", func(w http.ResponseWriter, r *http.Request) {})

	r.Get("/auth/login", ah.Login)
	r.Get("/auth/callback", ah.Callback)
	r.Get("/auth/logout", ah.Logout)
	r.Get("/auth/me", ah.Me)

	r.Route("/s", func(r chi.Router) {
		r.Use(h.requireAdmin)
		r.Get("/", h.sitesList)
		r.Post("/", h.sitesCreate)
		r.Get("/{id}", h.sitesDetail)
		r.Delete("/{id}", h.sitesDelete)
	})

	r.Post("/api/auth/backchannel-logout", ah.BackchannelLogout)

	return r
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

func (h *Handler) healthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "service": "analyticsdrop"})
}

func (h *Handler) index(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(`<!doctype html><html lang="es"><head><meta charset="utf-8">` +
		`<meta name="viewport" content="width=device-width,initial-scale=1">` +
		`<title>AnalyticsDrop</title></head><body><h1>AnalyticsDrop</h1>` +
		`<p>Analítica sin cookies ni identificadores de visitante. Solo agregados.</p>` +
		`<h2>Medir un sitio</h2>` +
		`<pre>&lt;script defer src="https://stats.example.com/b.js" ` +
		`data-sid="&lt;site-id&gt;" data-key="&lt;write-key&gt;"&gt;&lt;/script&gt;</pre>` +
		`<p>El panel vive en <code>/s/</code> (requiere sesión).</p></body></html>`))
}

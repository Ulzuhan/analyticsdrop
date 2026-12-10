package tests

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Ulzuhan/analyticsdrop/internal/config"
)

// With OIDC on, admin mode without an admin group or admin users would let
// every signed-in account administer: the server refuses to start instead.
func TestCheckAccessRefusesOpenAdmin(t *testing.T) {
	base := func() *config.Config {
		cfg := config.Load()
		cfg.OIDCIssuerURL = "https://id.example.invalid/auth/v1"
		cfg.OIDCClientID = "client"
		cfg.DevMode = false
		cfg.AccessMode = "admin"
		cfg.AdminGroup = ""
		cfg.AdminUsers = map[string]bool{}
		return cfg
	}
	if err := base().CheckAccess(); err == nil {
		t.Fatal("admin mode with OIDC and no admin group was accepted")
	}
	for name, change := range map[string]func(*config.Config){
		"admin group":      func(c *config.Config) { c.AdminGroup = "analyticsdrop-admins" },
		"admin users":      func(c *config.Config) { c.AdminUsers = map[string]bool{"ada": true} },
		"development mode": func(c *config.Config) { c.DevMode = true },
		"multi mode":       func(c *config.Config) { c.AccessMode = "multi" },
		"no OIDC":          func(c *config.Config) { c.OIDCClientID = "" },
	} {
		cfg := base()
		change(cfg)
		if err := cfg.CheckAccess(); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
}

// The provider's origin is allowed as a form target: a form posted after the
// session expired is redirected to sign in, and browsers check every hop.
func TestCSPFormActionAllowsTheProvider(t *testing.T) {
	fp := newFakeProvider(t)
	r, _, _ := oidcRouter(t, fp, "ops-admins", "")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "form-action 'self' "+fp.url()+";") {
		t.Fatalf("CSP form-action does not name the provider %s: %q", fp.url(), csp)
	}
	if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "img-src 'self'") {
		t.Fatalf("CSP lost its base: %q", csp)
	}
}

// ?sso=1 from another tool lands a signed-in visitor on the dashboard.
func TestIndexSSOQueryWithSessionGoesToTheDashboard(t *testing.T) {
	fp := newFakeProvider(t)
	r, _, _ := oidcRouter(t, fp, "ops-admins", "")
	cookie := loginFlow(t, r, fp)
	rec := authed(t, r, http.MethodGet, "/?sso=1", cookie)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/s/" {
		t.Fatalf("/?sso=1 with session = %d (%q), want 303 -> /s/", rec.Code, rec.Header().Get("Location"))
	}
}

// /auth/me tells who is asking, never the server-side session ID or groups.
func TestAuthMeHidesSessionIDAndGroups(t *testing.T) {
	fp := newFakeProvider(t)
	r, _, _ := oidcRouter(t, fp, "ops-admins", "")
	cookie := loginFlow(t, r, fp)
	rec := authed(t, r, http.MethodGet, "/auth/me", cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("/auth/me = %d", rec.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("/auth/me is not JSON: %v", err)
	}
	for _, hidden := range []string{"session_id", "groups", "created_at"} {
		if _, ok := body[hidden]; ok {
			t.Errorf("/auth/me exposes %q: %s", hidden, rec.Body.String())
		}
	}
	if body["user_id"] == "" || body["is_admin"] != true {
		t.Fatalf("/auth/me = %s", rec.Body.String())
	}
}

package tests

import (
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ulzuhan/analyticsdrop/internal/auth"
	"github.com/Ulzuhan/analyticsdrop/internal/config"
	"github.com/Ulzuhan/analyticsdrop/internal/database"
	"github.com/Ulzuhan/analyticsdrop/internal/handlers"
)

const (
	sessionCookie = "analyticsdrop_session"
	stateCookie   = "analyticsdrop_oidc_state"
)

func oidcRouter(t *testing.T, fp *fakeProvider, adminGroup, requiredGroup string) (http.Handler, *config.Config, *database.DB) {
	t.Helper()
	cfg := config.Load()
	cfg.DevMode = false
	cfg.OIDCIssuerURL = fp.url()
	cfg.OIDCClientID = "test-client"
	cfg.OIDCClientSecret = "test-secret"
	cfg.OIDCRedirectURI = "http://localhost:3469/auth/callback"
	cfg.AdminGroup = adminGroup
	cfg.RequiredGroup = requiredGroup
	cfg.DBPath = filepath.Join(t.TempDir(), "test.db")
	db, err := database.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return handlers.NewRouter(cfg, db, auth.NewAuthService(cfg, db), nil, nil), cfg, db
}

// loginFlow drives the real code flow against the fake provider and
// returns a session cookie. Anything it cannot do is the bug.
func loginFlow(t *testing.T, r http.Handler, fp *fakeProvider) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	login := httptest.NewRecorder()
	r.ServeHTTP(login, req)
	if login.Code != http.StatusSeeOther {
		t.Fatalf("login = %d, want 303 to the provider", login.Code)
	}
	var state *http.Cookie
	for _, c := range login.Result().Cookies() {
		if c.Name == stateCookie {
			state = c
		}
	}
	if state == nil {
		t.Fatalf("login set no state cookie")
	}
	parts := strings.Split(state.Value, ":")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		t.Fatalf("state cookie malformed: %q", state.Value)
	}
	fp.mu.Lock()
	fp.accessToken = "access-1"
	fp.idToken = fp.mintIDToken(parts[1], fp.sub)
	fp.mu.Unlock()

	cb := httptest.NewRequest(http.MethodGet, "/auth/callback?code=any-code&state="+parts[0], nil)
	cb.AddCookie(state)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, cb)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("callback = %d, want 303: %s", rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie && c.Value != "" {
			return c.Name + "=" + c.Value
		}
	}
	t.Fatalf("callback set no session cookie")
	return ""
}

func authed(t *testing.T, r http.Handler, method, path, cookie string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec
}

func TestOIDCLoginFlowGrantsAdmin(t *testing.T) {
	fp := newFakeProvider(t)
	r, _, _ := oidcRouter(t, fp, "ops-admins", "")
	cookie := loginFlow(t, r, fp)
	if rec := authed(t, r, http.MethodGet, "/s/", cookie); rec.Code != http.StatusOK {
		t.Fatalf("dashboard with group = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if rec := authed(t, r, http.MethodGet, "/auth/me", cookie); rec.Code != http.StatusOK {
		t.Fatalf("me = %d, want 200", rec.Code)
	} else if !strings.Contains(rec.Body.String(), `"username":"ada"`) {
		t.Fatalf("me should name the user: %s", rec.Body.String())
	}
}

func TestOIDCNonAdminForbidden(t *testing.T) {
	fp := newFakeProvider(t)
	fp.groups = []string{"viewer"}
	r, _, _ := oidcRouter(t, fp, "ops-admins", "")
	cookie := loginFlow(t, r, fp)
	if rec := authed(t, r, http.MethodGet, "/s/", cookie); rec.Code != http.StatusForbidden {
		t.Fatalf("dashboard without group = %d, want 403", rec.Code)
	}
	// Ingest is keyed by site write key and never touches sessions.
	if rec := authed(t, r, http.MethodPost, "/a/e", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("ingest bad body = %d, want 400 (not auth-shaped)", rec.Code)
	}
}

func TestRequiredGroupEnforcedAtLogin(t *testing.T) {
	fp := newFakeProvider(t)
	fp.groups = []string{"other"}
	r, _, _ := oidcRouter(t, fp, "", "analyticsdrop")

	req := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	login := httptest.NewRecorder()
	r.ServeHTTP(login, req)
	var state *http.Cookie
	for _, c := range login.Result().Cookies() {
		if c.Name == stateCookie {
			state = c
		}
	}
	if login.Code != http.StatusSeeOther || state == nil {
		t.Fatalf("login = %d, want 303: state cookie = %v", login.Code, state)
	}
	parts := strings.Split(state.Value, ":")
	fp.mu.Lock()
	fp.accessToken = "access-1"
	fp.idToken = fp.mintIDToken(parts[1], fp.sub)
	fp.mu.Unlock()

	cb := httptest.NewRequest(http.MethodGet, "/auth/callback?code=x&state="+parts[0], nil)
	cb.AddCookie(state)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, cb)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("login outside the required group = %d, want 400", rec.Code)
	}
}

func TestGroupRemovalRevokesLive(t *testing.T) {
	fp := newFakeProvider(t)
	fp.groups = []string{"analyticsdrop", "ops-admins"}
	r, _, _ := oidcRouter(t, fp, "ops-admins", "analyticsdrop")
	cookie := loginFlow(t, r, fp)
	if rec := authed(t, r, http.MethodGet, "/s/", cookie); rec.Code != http.StatusOK {
		t.Fatalf("dashboard before removal = %d, want 200", rec.Code)
	}
	fp.mu.Lock()
	fp.groups = []string{}
	fp.mu.Unlock()
	if rec := authed(t, r, http.MethodGet, "/s/", cookie); rec.Code != http.StatusUnauthorized {
		t.Fatalf("dashboard after removal = %d, want 401 from live UserInfo", rec.Code)
	}
}

func TestBackchannelLogoutKillsSession(t *testing.T) {
	fp := newFakeProvider(t)
	r, _, _ := oidcRouter(t, fp, "ops-admins", "")
	cookie := loginFlow(t, r, fp)

	postLogout := func(token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/backchannel-logout",
			strings.NewReader("logout_token="+token))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}

	logout := fp.mintLogoutToken(fp.key, fp.sub, "sid-1", "jti-1", time.Now().Unix())
	if rec := postLogout(logout); rec.Code != http.StatusOK {
		t.Fatalf("backchannel = %d, want 200", rec.Code)
	}
	if rec := postLogout(logout); rec.Code != http.StatusBadRequest {
		t.Fatalf("backchannel replay = %d, want 400", rec.Code)
	}
	if rec := authed(t, r, http.MethodGet, "/s/", cookie); rec.Code != http.StatusUnauthorized {
		t.Fatalf("dashboard after backchannel = %d, want 401", rec.Code)
	}
}

func TestBackchannelRejectsForgedAndEmpty(t *testing.T) {
	fp := newFakeProvider(t)
	r, _, _ := oidcRouter(t, fp, "ops-admins", "")
	_ = loginFlow(t, r, fp)

	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	forged := fp.mintLogoutToken(otherKey, fp.sub, "sid-1", "jti-x", time.Now().Unix())
	req := httptest.NewRequest(http.MethodPost, "/api/auth/backchannel-logout",
		strings.NewReader("logout_token="+forged))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("forged logout = %d, want 400", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/auth/backchannel-logout",
		strings.NewReader("logout_token="))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty logout = %d, want 400", rec.Code)
	}
}

func TestCallbackRejectsCSRFAndEmptyCode(t *testing.T) {
	fp := newFakeProvider(t)
	r, _, _ := oidcRouter(t, fp, "ops-admins", "")

	req := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	login := httptest.NewRecorder()
	r.ServeHTTP(login, req)
	var state *http.Cookie
	for _, c := range login.Result().Cookies() {
		if c.Name == stateCookie {
			state = c
		}
	}
	if login.Code != http.StatusSeeOther || state == nil {
		t.Fatalf("login = %d, want 303: state cookie = %v", login.Code, state)
	}
	cb := httptest.NewRequest(http.MethodGet, "/auth/callback?code=x&state=wrong", nil)
	cb.AddCookie(state)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, cb)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("wrong state = %d, want 400", rec.Code)
	}
	s := strings.Split(state.Value, ":")[0]
	cb = httptest.NewRequest(http.MethodGet, "/auth/callback?state="+s, nil)
	cb.AddCookie(state)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, cb)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing code = %d, want 400", rec.Code)
	}
}

func TestLoginWithoutOIDC(t *testing.T) {
	r := testRouter(t) // DevMode off, OIDC unset
	req := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("login without IdP = %d, want 503, never a session", rec.Code)
	}
	if rec := authed(t, r, http.MethodGet, "/s/", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous dashboard = %d, want 401", rec.Code)
	}
}

func TestOpenAdminBootstrapRule(t *testing.T) {
	fp := newFakeProvider(t)
	fp.groups = []string{}
	r, _, _ := oidcRouter(t, fp, "", "")
	cookie := loginFlow(t, r, fp)
	if rec := authed(t, r, http.MethodGet, "/s/", cookie); rec.Code != http.StatusOK {
		t.Fatalf("bootstrap admin = %d, want 200", rec.Code)
	}
}

func TestLogoutRevokesSession(t *testing.T) {
	fp := newFakeProvider(t)
	r, _, _ := oidcRouter(t, fp, "ops-admins", "")
	cookie := loginFlow(t, r, fp)

	req := httptest.NewRequest(http.MethodGet, "/auth/logout", nil)
	req.Header.Set("Cookie", cookie)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("logout = %d, want 303", rec.Code)
	}
	if rec := authed(t, r, http.MethodGet, "/s/", cookie); rec.Code != http.StatusUnauthorized {
		t.Fatalf("dashboard after logout = %d, want 401", rec.Code)
	}
}

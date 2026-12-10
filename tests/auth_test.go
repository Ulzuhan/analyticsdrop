package tests

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	loc, err := url.Parse(login.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse login redirect: %v", err)
	}
	q := loc.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		t.Fatalf("login redirect missing PKCE S256 challenge: %s", loc.String())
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
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		t.Fatalf("state cookie malformed: %q", state.Value)
	}
	sum := sha256.Sum256([]byte(parts[2]))
	wantChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
	if q.Get("code_challenge") != wantChallenge {
		t.Fatalf("code_challenge = %q, want %q", q.Get("code_challenge"), wantChallenge)
	}
	fp.mu.Lock()
	sub := fp.sub
	if fp.accessToken == "" {
		fp.accessToken = "access-1"
	}
	fp.mu.Unlock()
	minted := fp.mintIDToken(parts[1], sub)
	fp.mu.Lock()
	fp.idToken = minted
	fp.mu.Unlock()

	cb := httptest.NewRequest(http.MethodGet, "/auth/callback?code=any-code&state="+parts[0], nil)
	cb.AddCookie(state)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, cb)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("callback = %d, want 303: %s", rec.Code, rec.Body.String())
	}
	fp.mu.Lock()
	gotVerifier := fp.lastCodeVerifier
	fp.mu.Unlock()
	if gotVerifier != parts[2] {
		t.Fatalf("token endpoint received code_verifier=%q, want %q", gotVerifier, parts[2])
	}
	var clearedState bool
	var sessionVal string
	for _, c := range rec.Result().Cookies() {
		if c.Name == stateCookie && c.MaxAge < 0 {
			clearedState = true
		}
		if c.Name == sessionCookie && c.Value != "" {
			sessionVal = c.Name + "=" + c.Value
		}
	}
	if !clearedState {
		t.Fatalf("callback did not clear state cookie")
	}
	if sessionVal == "" {
		t.Fatalf("callback set no session cookie")
	}
	return sessionVal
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
	sub := fp.sub
	if fp.accessToken == "" {
		fp.accessToken = "access-1"
	}
	fp.mu.Unlock()
	minted := fp.mintIDToken(parts[1], sub)
	fp.mu.Lock()
	fp.idToken = minted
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

// The router's open rule for admin mode without admin group or users. Outside
// development config.Load refuses that configuration (TestCheckAccessRefusesOpenAdmin).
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

	getReq := httptest.NewRequest(http.MethodGet, "/auth/logout", nil)
	getReq.Header.Set("Cookie", cookie)
	getRec := httptest.NewRecorder()
	r.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET logout = %d, want 405", getRec.Code)
	}

	req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	req.Header.Set("Cookie", cookie)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST logout = %d, want 303", rec.Code)
	}
	if rec := authed(t, r, http.MethodGet, "/s/", cookie); rec.Code != http.StatusUnauthorized {
		t.Fatalf("dashboard after logout = %d, want 401", rec.Code)
	}
}

func TestRequiredGroupCaseInsensitiveAndTrimmed(t *testing.T) {
	fp := newFakeProvider(t)
	fp.groups = []string{"  AnalyticsDrop  ", "ops-admins"}
	r, _, _ := oidcRouter(t, fp, "ops-admins", "analyticsdrop")
	cookie := loginFlow(t, r, fp)
	if rec := authed(t, r, http.MethodGet, "/s/", cookie); rec.Code != http.StatusOK {
		t.Fatalf("dashboard with case/whitespace group = %d, want 200", rec.Code)
	}
}

func TestHandleCallbackDoesNotBlockLoginOrSession(t *testing.T) {
	fp := newFakeProvider(t)
	r, _, _ := oidcRouter(t, fp, "ops-admins", "")
	cookie := loginFlow(t, r, fp)

	// Start a second login flow and stall its /token exchange.
	req := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	login := httptest.NewRecorder()
	r.ServeHTTP(login, req)
	var state *http.Cookie
	for _, c := range login.Result().Cookies() {
		if c.Name == stateCookie {
			state = c
		}
	}
	if state == nil {
		t.Fatalf("missing state cookie")
	}
	parts := strings.Split(state.Value, ":")
	gate := make(chan struct{})
	fp.mu.Lock()
	sub := fp.sub
	fp.mu.Unlock()
	minted := fp.mintIDToken(parts[1], sub)
	fp.mu.Lock()
	fp.tokenGate = gate
	fp.idToken = minted
	fp.mu.Unlock()

	cbDone := make(chan int, 1)
	go func() {
		cb := httptest.NewRequest(http.MethodGet, "/auth/callback?code=slow&state="+parts[0], nil)
		cb.AddCookie(state)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, cb)
		cbDone <- rec.Code
	}()

	// Give the goroutine a moment to enter /token exchange.
	time.Sleep(30 * time.Millisecond)

	// Concurrent /auth/login and /auth/me must not block on the stalled callback.
	loginDone := make(chan int, 1)
	go func() {
		lrec := httptest.NewRecorder()
		r.ServeHTTP(lrec, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
		loginDone <- lrec.Code
	}()
	meDone := make(chan int, 1)
	go func() {
		mrec := authed(t, r, http.MethodGet, "/auth/me", cookie)
		meDone <- mrec.Code
	}()

	select {
	case code := <-loginDone:
		if code != http.StatusSeeOther {
			t.Fatalf("concurrent login = %d, want 303", code)
		}
	case <-time.After(500 * time.Millisecond):
		close(gate)
		t.Fatal("/auth/login blocked while HandleCallback waited on /token")
	}

	select {
	case code := <-meDone:
		if code != http.StatusOK {
			t.Fatalf("concurrent /auth/me = %d, want 200", code)
		}
	case <-time.After(500 * time.Millisecond):
		close(gate)
		t.Fatal("/auth/me blocked while HandleCallback waited on /token")
	}

	close(gate)
	if code := <-cbDone; code != http.StatusSeeOther {
		t.Fatalf("stalled callback = %d, want 303", code)
	}
}

func TestES256LoginAndBackchannelLogout(t *testing.T) {
	fp := newFakeProviderES256(t)
	r, _, _ := oidcRouter(t, fp, "ops-admins", "")
	cookie := loginFlow(t, r, fp)
	if rec := authed(t, r, http.MethodGet, "/s/", cookie); rec.Code != http.StatusOK {
		t.Fatalf("ES256 dashboard = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	logout := fp.mintLogoutToken(nil, fp.sub, "sid-1", "jti-es256", time.Now().Unix())
	req := httptest.NewRequest(http.MethodPost, "/api/auth/backchannel-logout", strings.NewReader("logout_token="+logout))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("ES256 backchannel = %d, want 200", rec.Code)
	}
	if rec := authed(t, r, http.MethodGet, "/s/", cookie); rec.Code != http.StatusUnauthorized {
		t.Fatalf("dashboard after ES256 backchannel = %d, want 401", rec.Code)
	}
}

func TestGoTrueGroupsFallbackFromAccessToken(t *testing.T) {
	fp := newFakeProviderES256(t)
	fp.omitUserInfoGroups = true
	fp.groups = []string{"analyticsdrop", "ops-admins"}
	fp.accessToken = fp.mintAccessTokenWithGroups(fp.sub, fp.groups)

	r, _, _ := oidcRouter(t, fp, "ops-admins", "analyticsdrop")
	cookie := loginFlow(t, r, fp)
	if rec := authed(t, r, http.MethodGet, "/s/", cookie); rec.Code != http.StatusOK {
		t.Fatalf("dashboard with JWT access_token groups = %d, want 200: %s", rec.Code, rec.Body.String())
	}
}

func TestInternalOIDCTransportAndPublicIssuer(t *testing.T) {
	fp := newFakeProviderES256(t)
	fp.publicIssuerOverride = "https://id.example.invalid/auth/v1"

	cfg := config.Load()
	cfg.DevMode = false
	cfg.OIDCIssuerURL = fp.publicIssuerOverride
	cfg.OIDCInternalBase = fp.url()
	cfg.OIDCClientID = "test-client"
	cfg.OIDCClientSecret = "test-secret"
	cfg.OIDCRedirectURI = "https://stats.example.invalid/auth/callback"
	cfg.AdminGroup = "ops-admins"
	cfg.DBPath = filepath.Join(t.TempDir(), "internal_oidc.db")
	db, err := database.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	r := handlers.NewRouter(cfg, db, auth.NewAuthService(cfg, db), nil, nil)

	// Browser redirect must keep the public origin, never the internal URL.
	loginReq := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	loginRec := httptest.NewRecorder()
	r.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusSeeOther {
		t.Fatalf("login = %d, want 303", loginRec.Code)
	}
	if loc := loginRec.Header().Get("Location"); !strings.HasPrefix(loc, "https://id.example.invalid/auth/v1/authorize") {
		t.Fatalf("authorize redirect = %q, want public origin", loc)
	}

	cookie := loginFlow(t, r, fp)
	if rec := authed(t, r, http.MethodGet, "/s/", cookie); rec.Code != http.StatusOK {
		t.Fatalf("dashboard via internal OIDC transport = %d, want 200", rec.Code)
	}
}

func TestHandleCallbackLazyReinitAfterStartupFailure(t *testing.T) {
	fp := newFakeProvider(t)
	fp.failDiscoveryOnce = true // NewAuthService discovery fails at startup

	r, _, _ := oidcRouter(t, fp, "ops-admins", "")

	// Fake a pre-issued state cookie from another instance and hit HandleCallback directly
	// while a.provider is still nil; HandleCallback must lazily reinitProvider().
	nonce := "nonce-lazy-1"
	state := "state-lazy-1"
	verifier := "verifier-lazy-1"
	fp.mu.Lock()
	sub := fp.sub
	fp.mu.Unlock()
	minted := fp.mintIDToken(nonce, sub)
	fp.mu.Lock()
	fp.accessToken = "access-1"
	fp.idToken = minted
	fp.mu.Unlock()

	cb := httptest.NewRequest(http.MethodGet, "/auth/callback?code=lazy-code&state="+state, nil)
	cb.AddCookie(&http.Cookie{Name: stateCookie, Value: state + ":" + nonce + ":" + verifier})
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, cb)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("callback after failed startup discovery = %d, want 303: %s", rec.Code, rec.Body.String())
	}
}

func TestIndexSSOQueryRedirectsToLogin(t *testing.T) {
	fp := newFakeProvider(t)
	r, _, _ := oidcRouter(t, fp, "ops-admins", "")

	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/?sso=1", nil))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/auth/login" {
		t.Fatalf("/?sso=1 without session = %d (%q), want 303 -> /auth/login", rec.Code, rec.Header().Get("Location"))
	}
}

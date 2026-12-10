package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Ulzuhan/analyticsdrop/internal/config"
	"github.com/Ulzuhan/analyticsdrop/internal/database"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	SessionCookieName = "analyticsdrop_session"
	StateCookieName   = "analyticsdrop_oidc_state"
	// Enforced server-side as well as in the browser: 12h, no sliding renewal.
	SessionTTL = 12 * time.Hour
)

type AuthService struct {
	mu           sync.Mutex // protects lazy provider initialization
	db           *database.DB
	cfg          *config.Config
	oidcClient   *http.Client
	oauth2Config *oauth2.Config
	verifier     *oidc.IDTokenVerifier
	provider     *oidc.Provider
}

func (a *AuthService) oidcCtx(ctx context.Context) context.Context {
	if a.oidcClient != nil {
		return oidc.ClientContext(ctx, a.oidcClient)
	}
	return ctx
}

func NewAuthService(cfg *config.Config, db *database.DB) *AuthService {
	as := &AuthService{cfg: cfg, db: db}
	if !cfg.IsOIDCConfigured() {
		log.Println("[AUTH] OIDC not configured; admin needs DEV_MODE on loopback.")
		return as
	}
	if cfg.OIDCInternalBase != "" {
		if c, err := internalOIDCClient(cfg.OIDCIssuerURL, cfg.OIDCInternalBase); err != nil {
			log.Printf("[WARN] Invalid OIDC internal base: %v", err)
		} else {
			as.oidcClient = c
		}
	}
	if cfg.IsBootstrapAdmin() && !cfg.DevMode {
		log.Println("[WARN] Bootstrap admin mode active: no admin group or users configured. Any authenticated user administers.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	provider, err := discoverProvider(as.oidcCtx(ctx), cfg.OIDCIssuerURL, cfg.OIDCInternalBase)
	if err != nil {
		log.Printf("[AUTH] OIDC discovery at %s failed: %v (will retry on login)", cfg.OIDCIssuerURL, err)
		return as
	}
	as.useProvider(provider)
	log.Printf("[AUTH] OIDC provider configured for %s", cfg.OIDCIssuerURL)
	return as
}

func (a *AuthService) useProvider(provider *oidc.Provider) {
	endpoint := provider.Endpoint()
	if mapped, err := publicEndpoint(endpoint, a.cfg.OIDCIssuerURL); err == nil {
		endpoint = mapped
	} else {
		log.Printf("[AUTH] Could not map the authorization endpoint to the public origin: %v", err)
	}
	// The secret goes in the request body (client_secret_post), as the client
	// is registered. Left to guess, oauth2 tries the Authorization header
	// first, and a provider that spends the code on that refusal (GoTrue)
	// fails the sign-in.
	endpoint.AuthStyle = oauth2.AuthStyleInParams
	a.provider = provider
	a.verifier = provider.Verifier(&oidc.Config{
		ClientID: a.cfg.OIDCClientID,
		// Issuer checked by hand in HandleCallback against validIssuer:
		// with an internal base there are two legitimate issuers.
		SkipIssuerCheck:      a.cfg.OIDCInternalBase != "",
		SupportedSigningAlgs: []string{oidc.RS256, oidc.ES256},
	})
	a.oauth2Config = &oauth2.Config{
		ClientID:     a.cfg.OIDCClientID,
		ClientSecret: a.cfg.OIDCClientSecret,
		RedirectURL:  a.cfg.OIDCRedirectURI,
		Endpoint:     endpoint,
		// No "groups" scope on purpose: providers carry membership in the
		// profile claims, and asking for an undefined scope fails the whole
		// sign-in with invalid_scope for a claim we already get.
		Scopes: []string{oidc.ScopeOpenID, "profile", "email"},
	}
}

// GetAuthURL starts the code flow: CSRF state, nonce, and PKCE verifier
// in a short-lived cookie, and authorization URL with S256 challenge.
func (a *AuthService) GetAuthURL(w http.ResponseWriter) (string, error) {
	a.mu.Lock()
	if a.oauth2Config == nil {
		if err := a.reinitProvider(); err != nil {
			a.mu.Unlock()
			return "", fmt.Errorf("OIDC is not available: %w", err)
		}
	}
	oauth2Cfg := a.oauth2Config
	a.mu.Unlock()

	state := randomKey(16)
	nonce := randomKey(16)
	pkceVerifier := oauth2.GenerateVerifier()
	http.SetCookie(w, &http.Cookie{
		Name:     StateCookieName,
		Value:    state + ":" + nonce + ":" + pkceVerifier,
		Path:     "/",
		MaxAge:   300,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   !a.cfg.DevMode,
	})
	return oauth2Cfg.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(pkceVerifier)), nil
}

// HandleCallback verifies state, nonce, PKCE, issuer and signature, loads live
// groups from UserInfo (the authorization source, not the token snapshot)
// and persists a server-side session bound to the access token lifetime.
func (a *AuthService) HandleCallback(r *http.Request) (*Session, error) {
	a.mu.Lock()
	if a.oauth2Config == nil || a.verifier == nil || a.provider == nil {
		if err := a.reinitProvider(); err != nil {
			a.mu.Unlock()
			return nil, errors.New("OIDC is not configured")
		}
	}
	oauth2Cfg := a.oauth2Config
	verifier := a.verifier
	provider := a.provider
	a.mu.Unlock()
	if oauth2Cfg == nil || verifier == nil || provider == nil {
		return nil, errors.New("OIDC is not configured")
	}
	stateCookie, err := r.Cookie(StateCookieName)
	if err != nil {
		return nil, errors.New("missing OIDC state cookie")
	}
	parts := strings.Split(stateCookie.Value, ":")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, errors.New("invalid state cookie format")
	}
	if q := r.URL.Query().Get("state"); q == "" || q != parts[0] {
		return nil, errors.New("invalid or mismatched OIDC state (possible CSRF)")
	}
	code := r.URL.Query().Get("code")
	if code == "" {
		return nil, errors.New("missing authorization code in callback")
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	ctx = a.oidcCtx(ctx)
	oauth2Token, err := oauth2Cfg.Exchange(ctx, code, oauth2.VerifierOption(parts[2]))
	if err != nil {
		return nil, fmt.Errorf("failed to exchange token: %w", err)
	}
	rawIDToken, ok := oauth2Token.Extra("id_token").(string)
	if !ok {
		return nil, errors.New("missing id_token in token response")
	}
	idToken, err := verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return nil, fmt.Errorf("failed to verify ID token: %w", err)
	}
	if !validIssuer(idToken.Issuer, a.cfg.OIDCIssuerURL, a.cfg.OIDCInternalBase) {
		return nil, fmt.Errorf("ID token issued by an unexpected provider: %q", idToken.Issuer)
	}
	if idToken.Nonce != parts[1] {
		return nil, errors.New("ID token nonce does not match")
	}

	var claims struct {
		Subject           string   `json:"sub"`
		PreferredUsername string   `json:"preferred_username"`
		Email             string   `json:"email"`
		Name              string   `json:"name"`
		Groups            []string `json:"groups"`
		SID               string   `json:"sid"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return nil, fmt.Errorf("failed to parse token claims: %w", err)
	}
	username := claims.PreferredUsername
	if username == "" {
		username = claims.Email
	}
	if username == "" {
		username = claims.Subject
	}
	session := &Session{
		UserID:    claims.Subject,
		Username:  username,
		Email:     claims.Email,
		Groups:    claims.Groups,
		CreatedAt: time.Now().Unix(),
	}
	if err := a.authorizeWithProvider(ctx, provider, oauth2Token, session); err != nil {
		return nil, err
	}
	session.IsAdmin = a.cfg.IsAdmin(session.Username, session.Groups) || a.cfg.IsBootstrapAdmin()
	if err := a.saveOIDCSession(ctx, session, claims.SID, oauth2Token); err != nil {
		return nil, err
	}
	return session, nil
}

// SetSessionCookie seals the session into an HttpOnly cookie. The cookie
// carries identity; groups, admin status, and the access token stay server-side.
func (a *AuthService) SetSessionCookie(w http.ResponseWriter, session *Session) error {
	issued := *session
	issued.Groups = nil
	issued.IsAdmin = false
	if issued.CreatedAt == 0 {
		issued.CreatedAt = time.Now().Unix()
	}
	data, err := json.Marshal(issued)
	if err != nil {
		return err
	}
	sealed, err := seal(data, a.cfg.SessionSecret)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    sealed,
		Path:     "/",
		MaxAge:   int(SessionTTL / time.Second),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   !a.cfg.DevMode,
	})
	return nil
}

// ClearStateCookie expires the short-lived OIDC state/nonce/PKCE cookie.
func (a *AuthService) ClearStateCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     StateCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   !a.cfg.DevMode,
	})
}

func (a *AuthService) ClearSessionCookie(w http.ResponseWriter) {
	for _, name := range []string{SessionCookieName, StateCookieName} {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			Secure:   !a.cfg.DevMode,
		})
	}
}

// GetSession opens the cookie and re-authorizes against live UserInfo.
// A forged cookie fails the seal; an expired or revoked one fails the
// store or the provider. There is no cached-groups fallback: when the
// provider cannot be reached, access is denied, not granted on stale data.
func (a *AuthService) GetSession(r *http.Request) (*Session, error) {
	cookie, err := r.Cookie(SessionCookieName)
	if err != nil || cookie.Value == "" {
		if a.cfg.DevMode && !a.cfg.IsOIDCConfigured() {
			return &Session{
				UserID: "dev-user-id", Username: "dev-user",
				Email: "dev@localhost", IsAdmin: true, CreatedAt: time.Now().Unix(),
			}, nil
		}
		return nil, errors.New("no session cookie found")
	}
	raw, err := openSeal(cookie.Value, a.cfg.SessionSecret)
	if err != nil {
		return nil, err
	}
	var session Session
	if err := json.Unmarshal(raw, &session); err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	if session.CreatedAt <= 0 || session.CreatedAt > now || now-session.CreatedAt >= int64(SessionTTL/time.Second) {
		return nil, errors.New("expired or invalid session timestamp")
	}
	if a.cfg.IsOIDCConfigured() {
		if err := a.authorizeSession(r.Context(), &session); err != nil {
			return nil, err
		}
	}
	session.IsAdmin = a.cfg.IsAdmin(session.Username, session.Groups) ||
		a.cfg.IsBootstrapAdmin() ||
		(a.cfg.DevMode && !a.cfg.IsOIDCConfigured() && session.Username == "dev-user")
	return &session, nil
}

func (a *AuthService) reinitProvider() error {
	if !a.cfg.IsOIDCConfigured() {
		return errors.New("OIDC configuration is missing (issuer and client ID)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	provider, err := discoverProvider(a.oidcCtx(ctx), a.cfg.OIDCIssuerURL, a.cfg.OIDCInternalBase)
	if err != nil {
		return err
	}
	a.useProvider(provider)
	return nil
}

func randomKey(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

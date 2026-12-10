package tests

// A synthetic OIDC provider for auth tests: discovery, JWKS, token and
// userinfo endpoints backed by an in-test RSA (RS256) or ECDSA P-256 (ES256) key.
// Supports simulating GoTrue (ES256, UserInfo returning sub-only with groups in
// JWT access_token, and public-origin discovery rewritten through OIDCInternalBase).

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeProvider struct {
	t                    *testing.T
	srv                  *httptest.Server
	key                  *rsa.PrivateKey
	ecKey                *ecdsa.PrivateKey
	useES256             bool
	mu                   sync.Mutex
	sub                  string
	username             string
	groups               []string
	idToken              string
	accessToken          string
	lastCodeVerifier     string
	tokenGate            chan struct{}
	omitUserInfoGroups   bool
	publicIssuerOverride string
	failDiscoveryOnce    bool
}

func newFakeProvider(t *testing.T) *fakeProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate test key: %v", err)
	}
	return newFakeProviderWithKeys(t, key, nil, false)
}

func newFakeProviderES256(t *testing.T) *fakeProvider {
	t.Helper()
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate test EC key: %v", err)
	}
	return newFakeProviderWithKeys(t, nil, ecKey, true)
}

func newFakeProviderWithKeys(t *testing.T, key *rsa.PrivateKey, ecKey *ecdsa.PrivateKey, useES256 bool) *fakeProvider {
	t.Helper()
	fp := &fakeProvider{
		t:        t,
		key:      key,
		ecKey:    ecKey,
		useES256: useES256,
		sub:      "user-123",
		username: "ada",
		groups:   []string{"ops-admins"},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", fp.serveDiscovery)
	mux.HandleFunc("/auth/v1/.well-known/openid-configuration", fp.serveDiscovery)
	mux.HandleFunc("/jwks", fp.serveJWKS)
	mux.HandleFunc("/auth/v1/jwks", fp.serveJWKS)
	mux.HandleFunc("/token", fp.serveToken)
	mux.HandleFunc("/auth/v1/token", fp.serveToken)
	mux.HandleFunc("/userinfo", fp.serveUserinfo)
	mux.HandleFunc("/auth/v1/userinfo", fp.serveUserinfo)
	fp.srv = httptest.NewServer(mux)
	t.Cleanup(fp.srv.Close)
	return fp
}

func (fp *fakeProvider) url() string { return fp.srv.URL }

func (fp *fakeProvider) issuer() string {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	if fp.publicIssuerOverride != "" {
		return fp.publicIssuerOverride
	}
	return fp.srv.URL
}

func (fp *fakeProvider) serveDiscovery(w http.ResponseWriter, _ *http.Request) {
	fp.mu.Lock()
	if fp.failDiscoveryOnce {
		fp.failDiscoveryOnce = false
		fp.mu.Unlock()
		http.Error(w, "starting up", http.StatusServiceUnavailable)
		return
	}
	pub := fp.publicIssuerOverride
	fp.mu.Unlock()
	base := fp.url()
	if pub != "" {
		base = strings.TrimRight(pub, "/")
	}
	writeFakeJSON(w, map[string]any{
		"issuer":                                base,
		"authorization_endpoint":                base + "/authorize",
		"token_endpoint":                        base + "/token",
		"userinfo_endpoint":                     base + "/userinfo",
		"jwks_uri":                              base + "/jwks",
		"id_token_signing_alg_values_supported": []string{"RS256", "ES256"},
	})
}

func (fp *fakeProvider) serveJWKS(w http.ResponseWriter, _ *http.Request) {
	if fp.useES256 {
		x := base64.RawURLEncoding.EncodeToString(fp.ecKey.PublicKey.X.FillBytes(make([]byte, 32)))
		y := base64.RawURLEncoding.EncodeToString(fp.ecKey.PublicKey.Y.FillBytes(make([]byte, 32)))
		writeFakeJSON(w, map[string]any{"keys": []any{map[string]string{
			"kty": "EC", "kid": "testkey", "use": "sig", "alg": "ES256", "crv": "P-256", "x": x, "y": y,
		}}})
		return
	}
	n := base64.RawURLEncoding.EncodeToString(fp.key.PublicKey.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(fp.key.PublicKey.E)).Bytes())
	writeFakeJSON(w, map[string]any{"keys": []any{map[string]string{
		"kty": "RSA", "kid": "testkey", "use": "sig", "alg": "RS256", "n": n, "e": e,
	}}})
}

func (fp *fakeProvider) serveToken(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	// Like GoTrue with a client registered as client_secret_post: a secret in
	// the Authorization header is refused, and the attempt spends the code, so
	// a client that guesses the header first cannot recover by retrying.
	if r.Header.Get("Authorization") != "" || r.PostForm.Get("client_id") == "" {
		fp.mu.Lock()
		fp.idToken = ""
		fp.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
		return
	}
	verifier := r.PostForm.Get("code_verifier")
	fp.mu.Lock()
	gate := fp.tokenGate
	fp.lastCodeVerifier = verifier
	fp.mu.Unlock()
	if gate != nil {
		<-gate
	}
	fp.mu.Lock()
	defer fp.mu.Unlock()
	if fp.idToken == "" {
		http.Error(w, "no token minted", http.StatusBadRequest)
		return
	}
	writeFakeJSON(w, map[string]any{
		"access_token": fp.accessToken,
		"token_type":   "Bearer",
		"expires_in":   3600,
		"id_token":     fp.idToken,
	})
}

func (fp *fakeProvider) serveUserinfo(w http.ResponseWriter, r *http.Request) {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+fp.accessToken {
		http.Error(w, "bad token", http.StatusUnauthorized)
		return
	}
	if fp.omitUserInfoGroups {
		writeFakeJSON(w, map[string]any{"sub": fp.sub})
		return
	}
	writeFakeJSON(w, map[string]any{"sub": fp.sub, "groups": fp.groups})
}

func writeFakeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// mintIDToken signs an ID token the verifier will accept: correct issuer
// and audience, a caller-supplied nonce, and the caller-supplied subject.
func (fp *fakeProvider) mintIDToken(nonce, sub string) string {
	fp.t.Helper()
	now := time.Now().Unix()
	fp.mu.Lock()
	iss := fp.srv.URL
	if fp.publicIssuerOverride != "" {
		iss = fp.publicIssuerOverride
	}
	username := fp.username
	fp.mu.Unlock()
	if username == "" {
		username = "ada"
	}
	return fp.mint(map[string]any{
		"iss": iss, "sub": sub, "aud": "test-client",
		"exp": now + 3600, "iat": now, "nonce": nonce,
		"email": username + "@example.com", "preferred_username": username, "sid": "sid-1",
	})
}

func (fp *fakeProvider) mintAccessTokenWithGroups(sub string, groups []string) string {
	fp.t.Helper()
	now := time.Now().Unix()
	return fp.mint(map[string]any{
		"iss": fp.issuer(), "sub": sub, "exp": now + 3600, "iat": now, "groups": groups,
	})
}

// mintLogoutToken signs a back-channel logout token: no nonce by spec,
// jti for anti-replay, sub and sid selecting the sessions to kill.
func (fp *fakeProvider) mintLogoutToken(key *rsa.PrivateKey, sub, sid, jti string, iat int64) string {
	if key == nil && fp.useES256 {
		return mintWithECKey(fp.t, fp.ecKey, map[string]any{
			"iss": fp.issuer(), "sub": sub, "aud": "test-client",
			"iat": iat, "jti": jti, "sid": sid,
			"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
		})
	}
	return mintWithKey(fp.t, key, map[string]any{
		"iss": fp.issuer(), "sub": sub, "aud": "test-client",
		"iat": iat, "jti": jti, "sid": sid,
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
	})
}

func (fp *fakeProvider) mint(claims map[string]any) string {
	fp.t.Helper()
	if fp.useES256 {
		return mintWithECKey(fp.t, fp.ecKey, claims)
	}
	return mintWithKey(fp.t, fp.key, claims)
}

func mintWithKey(t *testing.T, key *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"testkey","typ":"JWT"}`))
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	payload := base64.RawURLEncoding.EncodeToString(payloadBytes)
	signing := header + "." + payload
	digest := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func mintWithECKey(t *testing.T, key *ecdsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","kid":"testkey","typ":"JWT"}`))
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	payload := base64.RawURLEncoding.EncodeToString(payloadBytes)
	signing := header + "." + payload
	digest := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("sign ES256: %v", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig)
}

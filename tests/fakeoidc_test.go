package tests

// A synthetic OIDC provider for auth tests: discovery, JWKS, token and
// userinfo endpoints backed by an in-test RSA key. It lets the suite drive
// the real login → callback → session → backchannel path without any
// network beyond loopback, the same way the HTTP suites exercise the
// binary instead of asserting on mocks.

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

type fakeProvider struct {
	t           *testing.T
	srv         *httptest.Server
	key         *rsa.PrivateKey
	mu          sync.Mutex
	sub         string
	groups      []string
	idToken     string
	accessToken string
}

func newFakeProvider(t *testing.T) *fakeProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate test key: %v", err)
	}
	fp := &fakeProvider{t: t, key: key, sub: "user-123", groups: []string{"ops-admins"}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", fp.serveDiscovery)
	mux.HandleFunc("/jwks", fp.serveJWKS)
	mux.HandleFunc("/token", fp.serveToken)
	mux.HandleFunc("/userinfo", fp.serveUserinfo)
	fp.srv = httptest.NewServer(mux)
	t.Cleanup(fp.srv.Close)
	return fp
}

func (fp *fakeProvider) url() string { return fp.srv.URL }

func (fp *fakeProvider) serveDiscovery(w http.ResponseWriter, _ *http.Request) {
	writeFakeJSON(w, map[string]string{
		"issuer":                 fp.url(),
		"authorization_endpoint": fp.url() + "/authorize",
		"token_endpoint":         fp.url() + "/token",
		"userinfo_endpoint":      fp.url() + "/userinfo",
		"jwks_uri":               fp.url() + "/jwks",
	})
}

func (fp *fakeProvider) serveJWKS(w http.ResponseWriter, _ *http.Request) {
	n := base64.RawURLEncoding.EncodeToString(fp.key.PublicKey.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(fp.key.PublicKey.E)).Bytes())
	writeFakeJSON(w, map[string]any{"keys": []any{map[string]string{
		"kty": "RSA", "kid": "testkey", "use": "sig", "alg": "RS256", "n": n, "e": e,
	}}})
}

func (fp *fakeProvider) serveToken(w http.ResponseWriter, _ *http.Request) {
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
	return fp.mint(map[string]any{
		"iss": fp.url(), "sub": sub, "aud": "test-client",
		"exp": now + 3600, "iat": now, "nonce": nonce,
		"email": "ada@example.com", "preferred_username": "ada", "sid": "sid-1",
	})
}

// mintLogoutToken signs a back-channel logout token: no nonce by spec,
// jti for anti-replay, sub and sid selecting the sessions to kill.
func (fp *fakeProvider) mintLogoutToken(key *rsa.PrivateKey, sub, sid, jti string, iat int64) string {
	return mintWithKey(fp.t, key, map[string]any{
		"iss": fp.url(), "sub": sub, "aud": "test-client",
		"iat": iat, "jti": jti, "sid": sid,
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
	})
}

func (fp *fakeProvider) mint(claims map[string]any) string {
	fp.t.Helper()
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

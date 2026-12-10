package auth

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Talking to the identity provider by the short way.
//
// Two containers on the same host that speak through the public hostname
// send traffic out to the internet and back through the tunnel to reach a
// neighbour — slow, and dead the moment the tunnel is. So only the
// server-to-server calls take the internal address; the browser keeps the
// public one, which is the only one it can reach and the one the token's
// `iss` must match.

// discoverProvider resolves the provider, over internalBase when given.
func discoverProvider(ctx context.Context, issuer, internalBase string) (*oidc.Provider, error) {
	if internalBase == "" {
		return oidc.NewProvider(ctx, issuer)
	}
	if client, err := internalOIDCClient(issuer, internalBase); err == nil && client != nil {
		ctx = oidc.ClientContext(ctx, client)
	}
	internalURL, err := withOrigin(issuer, internalBase)
	if err != nil {
		return nil, fmt.Errorf("OIDC internal base is not a usable URL: %w", err)
	}
	// Fetch inside, keep validating `iss` as the public one: the token is
	// signed for the public issuer and must stay that way.
	return oidc.NewProvider(oidc.InsecureIssuerURLContext(ctx, issuer), internalURL)
}

// validIssuer accepts the public issuer and, when discovery goes inside,
// the internal one too: the provider derives `iss` from the Host it was
// asked on, and the code exchange is made over the internal address. Both
// are the same provider. Anything else is rejected.
func validIssuer(received, issuer, internalBase string) bool {
	accepted := []string{issuer}
	if internalBase != "" {
		if internalURL, err := withOrigin(issuer, internalBase); err == nil && internalURL != issuer {
			accepted = append(accepted, internalURL)
		}
	}
	for _, expected := range accepted {
		// Providers disagree about the trailing slash; the rest must match.
		if strings.TrimRight(received, "/") == strings.TrimRight(expected, "/") {
			return true
		}
	}
	return false
}

// publicEndpoint rewrites the authorization URL back to the public
// origin: discovery answered with internal addresses because that is
// where it was asked, and the browser cannot reach those. The token
// endpoint stays internal — that call is made by this server.
func publicEndpoint(endpoint oauth2.Endpoint, issuer string) (oauth2.Endpoint, error) {
	pub, err := url.Parse(issuer)
	if err != nil {
		return endpoint, err
	}
	rewritten, err := withOrigin(endpoint.AuthURL, pub.Scheme+"://"+pub.Host)
	if err != nil {
		return endpoint, err
	}
	endpoint.AuthURL = rewritten
	return endpoint, nil
}

// withOrigin swaps the origin of a URL while keeping its path. Host and
// port are set separately, never through Host: the Host setter keeps the
// existing port when the new value carries none, which would smuggle the
// internal port into the address the browser is sent to.
func withOrigin(target, origin string) (string, error) {
	u, err := url.Parse(target)
	if err != nil {
		return "", err
	}
	o, err := url.Parse(origin)
	if err != nil {
		return "", err
	}
	if o.Host == "" {
		return "", fmt.Errorf("origin %q has no host", origin)
	}
	u.Scheme = o.Scheme
	u.Host = o.Hostname()
	if o.Port() != "" {
		u.Host = o.Hostname() + ":" + o.Port()
	}
	return u.String(), nil
}

type internalOIDCTransport struct {
	publicScheme string
	publicHost   string
	internal     *url.URL
	base         http.RoundTripper
}

func (t *internalOIDCTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL != nil && strings.EqualFold(req.URL.Scheme, t.publicScheme) && strings.EqualFold(req.URL.Host, t.publicHost) {
		r2 := req.Clone(req.Context())
		u := *req.URL
		u.Scheme = t.internal.Scheme
		u.Host = t.internal.Host
		r2.URL = &u
		r2.Host = t.internal.Host
		return t.base.RoundTrip(r2)
	}
	return t.base.RoundTrip(req)
}

func internalOIDCClient(issuer, internalBase string) (*http.Client, error) {
	if internalBase == "" {
		return nil, nil
	}
	pub, err := url.Parse(issuer)
	if err != nil || pub.Scheme == "" || pub.Host == "" {
		return nil, fmt.Errorf("invalid OIDC issuer %q", issuer)
	}
	internal, err := url.Parse(internalBase)
	if err != nil || internal.Scheme == "" || internal.Host == "" {
		return nil, fmt.Errorf("ANALYTICSDROP_OIDC_INTERNAL_BASE is not a usable URL: %q", internalBase)
	}
	return &http.Client{
		Transport: &internalOIDCTransport{
			publicScheme: pub.Scheme,
			publicHost:   pub.Host,
			internal:     internal,
			base:         http.DefaultTransport,
		},
	}, nil
}

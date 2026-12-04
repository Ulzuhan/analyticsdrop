package auth

import (
	"context"
	"fmt"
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

// descubrirProveedor resolves the provider, over internalBase when given.
func descubrirProveedor(ctx context.Context, issuer, internalBase string) (*oidc.Provider, error) {
	if internalBase == "" {
		return oidc.NewProvider(ctx, issuer)
	}
	interno, err := enOrigen(issuer, internalBase)
	if err != nil {
		return nil, fmt.Errorf("OIDC internal base is not a usable URL: %w", err)
	}
	// Fetch inside, keep validating `iss` as the public one: the token is
	// signed for the public issuer and must stay that way.
	return oidc.NewProvider(oidc.InsecureIssuerURLContext(ctx, issuer), interno)
}

// emisorValido accepts the public issuer and, when discovery goes inside,
// the internal one too: the provider derives `iss` from the Host it was
// asked on, and the code exchange is made over the internal address. Both
// are the same provider. Anything else is rejected.
func emisorValido(recibido, issuer, internalBase string) bool {
	aceptados := []string{issuer}
	if internalBase != "" {
		if interno, err := enOrigen(issuer, internalBase); err == nil && interno != issuer {
			aceptados = append(aceptados, interno)
		}
	}
	for _, esperado := range aceptados {
		// Providers disagree about the trailing slash; the rest must match.
		if strings.TrimRight(recibido, "/") == strings.TrimRight(esperado, "/") {
			return true
		}
	}
	return false
}

// endpointPublico rewrites the authorization URL back to the public
// origin: discovery answered with internal addresses because that is
// where it was asked, and the browser cannot reach those. The token
// endpoint stays internal — that call is made by this server.
func endpointPublico(endpoint oauth2.Endpoint, issuer string) (oauth2.Endpoint, error) {
	publico, err := url.Parse(issuer)
	if err != nil {
		return endpoint, err
	}
	reescrito, err := enOrigen(endpoint.AuthURL, publico.Scheme+"://"+publico.Host)
	if err != nil {
		return endpoint, err
	}
	endpoint.AuthURL = reescrito
	return endpoint, nil
}

// enOrigen swaps the origin of a URL while keeping its path. Host and
// port are set separately, never through Host: the Host setter keeps the
// existing port when the new value carries none, which would smuggle the
// internal port into the address the browser is sent to.
func enOrigen(destino, origen string) (string, error) {
	u, err := url.Parse(destino)
	if err != nil {
		return "", err
	}
	o, err := url.Parse(origen)
	if err != nil {
		return "", err
	}
	if o.Host == "" {
		return "", fmt.Errorf("origin %q has no host", origen)
	}
	u.Scheme = o.Scheme
	u.Host = o.Hostname()
	if o.Port() != "" {
		u.Host = o.Hostname() + ":" + o.Port()
	}
	return u.String(), nil
}

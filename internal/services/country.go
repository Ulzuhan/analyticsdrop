package services

import (
	"net/http"
	"strings"
)

// ExtractCountry resolves an ISO 3166-1 alpha-2 country code from trusted
// reverse-proxy edge headers (e.g. Cloudflare CF-IPCountry or Nginx/Caddy X-Country).
//
// Privacy invariant: This function NEVER reads, forwards, or stores visitor
// IP addresses (such as client address headers). Only the pre-resolved 2-letter
// country code is inspected.
func ExtractCountry(r *http.Request) string {
	for _, header := range []string{
		"CF-IPCountry",
		"X-Country",
		"X-Geo-Country",
		"CloudFront-Viewer-Country",
		"X-Vercel-IP-Country",
	} {
		raw := strings.TrimSpace(r.Header.Get(header))
		if len(raw) == 2 && isAlpha(raw) {
			code := strings.ToUpper(raw)
			// Exclude common non-country placeholders (e.g. Cloudflare XX = Unknown, T1 = Tor)
			if code != "XX" && code != "T1" {
				return code
			}
		}
	}
	return ""
}

func isAlpha(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			return false
		}
	}
	return true
}

package tests

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// The checks the workshop's check-chrome runs on every KaiCorp Labs tool,
// applied to AnalyticsDrop's own pages: switcher, current app, brand link to
// "/", a sign-in target and the footer's family links.
func TestHouseChromeLikeCheckChrome(t *testing.T) {
	r, cfg, _ := testRouterDev(t)
	cfg.FooterLinks = true
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	page := rec.Body.String()
	checks := map[string]bool{
		`lang="en"`:                  strings.Contains(page, `<html lang="en"`),
		"app switcher":               strings.Contains(page, `id="kc-app-switcher"`),
		"AnalyticsDrop is current":   currentApp(page) == "AnalyticsDrop",
		`brand link to "/"`:          regexp.MustCompile(`href=["']/["']`).MatchString(page),
		"sign-in target":             strings.Contains(page, `href="/auth/login"`),
		"color-scheme light dark":    strings.Contains(page, `<meta name="color-scheme" content="light dark">`),
		"house mark is served by us": strings.Contains(page, `src="/static/kaicorp-mark.png"`),
	}
	for _, label := range []string{"TabUp", "QR-Forge", "DocDrop", "SecretDrop", "Pixelforge", "LinkUp", "TripPanel", "Account", "Privacy"} {
		checks["footer has "+label] = strings.Contains(page, ">"+label+"<")
	}
	for label, ok := range checks {
		if !ok {
			t.Errorf("chrome check failed: %s", label)
		}
	}
	mark := httptest.NewRecorder()
	r.ServeHTTP(mark, httptest.NewRequest(http.MethodGet, "/static/kaicorp-mark.png", nil))
	if mark.Code != http.StatusOK || mark.Header().Get("Content-Type") != "image/png" || mark.Body.Len() == 0 {
		t.Fatalf("house mark = %d %q", mark.Code, mark.Header().Get("Content-Type"))
	}
}

// A browser gets errors as pages with the chrome; anything else gets JSON.
func TestErrorsArePagesForBrowsersAndJSONOtherwise(t *testing.T) {
	r, _, _ := testRouterDev(t)
	for _, path := range []string{"/nowhere", "/s/does-not-exist"} {
		html := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		r.ServeHTTP(html, req)
		if html.Code != http.StatusNotFound || !strings.HasPrefix(html.Header().Get("Content-Type"), "text/html") ||
			!strings.Contains(html.Body.String(), "<h1>Not Found</h1>") {
			t.Fatalf("%s for a browser = %d %q", path, html.Code, html.Header().Get("Content-Type"))
		}
		api := doJSONHeaders(t, r, http.MethodGet, path, nil, map[string]string{"Accept": "application/json"})
		if api.Code != http.StatusNotFound || !strings.Contains(api.Body.String(), `"code":"not_found"`) {
			t.Fatalf("%s for an API client = %d %s", path, api.Code, api.Body.String())
		}
	}
}

// currentApp is the name inside the switcher link marked aria-current="page".
func currentApp(page string) string {
	m := regexp.MustCompile(`<a[^>]+class="kc-switcher-link"[^>]+aria-current="page"[^>]*>([\s\S]*?)</a>`).FindStringSubmatch(page)
	if m == nil {
		m = regexp.MustCompile(`<a[^>]+aria-current="page"[^>]+class="kc-switcher-link"[^>]*>([\s\S]*?)</a>`).FindStringSubmatch(page)
	}
	if m == nil {
		return ""
	}
	name := regexp.MustCompile(`<span>([^<]+)</span>`).FindStringSubmatch(m[1])
	if name == nil {
		return ""
	}
	return name[1]
}

package tests

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBeaconServed(t *testing.T) {
	r := testRouter(t)
	req := httptest.NewRequest(http.MethodGet, "/b.js", nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("beacon = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/javascript" {
		t.Fatalf("beacon content-type = %q, want application/javascript", ct)
	}
	body := rec.Body.String()
	if len(body) >= 1024 {
		t.Fatalf("beacon is %d bytes, want under 1KB (1024 bytes)", len(body))
	}
	// The beacon must use fetch first (credentials omitted + keepalive) and
	// fall back to sendBeacon using text/plain to avoid CORS preflight issues.
	if !strings.Contains(body, `fetch(ep,{method:"POST",credentials:"omit",keepalive:true`) {
		t.Fatalf("beacon should use fetch with credentials:omit and keepalive: %s", body)
	}
	if !strings.Contains(body, `.catch(viaBeacon)`) {
		t.Fatalf("beacon fetch should fall back to viaBeacon on failure: %s", body)
	}
	if !strings.Contains(body, "navigator.sendBeacon(") {
		t.Fatalf("beacon should include sendBeacon fallback: %s", body)
	}
	if !strings.Contains(body, `type:"text/plain"`) {
		t.Fatalf("beacon sendBeacon fallback must use text/plain: %s", body)
	}
	if !strings.Contains(body, `"omit"`) {
		t.Fatalf("beacon should send credentials omitted")
	}
	if !strings.Contains(body, `data-spa`) || !strings.Contains(body, `pushState`) || !strings.Contains(body, `popstate`) {
		t.Fatalf("beacon should support opt-in data-spa navigation tracking: %s", body)
	}
	if c := rec.Header().Get("Set-Cookie"); c != "" {
		t.Fatalf("beacon sets cookie %q, want none", c)
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "max-age=3600") {
		t.Fatalf("beacon cache = %q, want public max-age=3600", cc)
	}
}

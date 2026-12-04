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
	if len(body) > 3072 {
		t.Fatalf("beacon is %d bytes, want under 3KB", len(body))
	}
	// The beacon must work on unload (sendBeacon) and by default send no
	// credentials. If either disappears, embedded sites silently go dark.
	if !strings.Contains(body, "sendBeacon") {
		t.Fatalf("beacon should prefer sendBeacon")
	}
	if !strings.Contains(body, `"omit"`) {
		t.Fatalf("beacon should send credentials omitted")
	}
	if c := rec.Header().Get("Set-Cookie"); c != "" {
		t.Fatalf("beacon sets cookie %q, want none", c)
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "max-age=3600") {
		t.Fatalf("beacon cache = %q, want public max-age=3600", cc)
	}
}

package tests

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ulzuhan/analyticsdrop/internal/auth"
	"github.com/Ulzuhan/analyticsdrop/internal/config"
	"github.com/Ulzuhan/analyticsdrop/internal/database"
	"github.com/Ulzuhan/analyticsdrop/internal/handlers"
	"github.com/Ulzuhan/analyticsdrop/internal/services"
)

func TestIngestAggregatesIntoOneCell(t *testing.T) {
	r, _, db := testRouterDev(t)
	id, key := createSite(t, r, "example.com")

	for i := 0; i < 3; i++ {
		rec := postView(t, r, id, key, "/precios", "", true)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("ingest %d = %d, want 204: %s", i, rec.Code, rec.Body.String())
		}
		if c := rec.Header().Get("Set-Cookie"); c != "" {
			t.Fatalf("ingest sets cookie %q, want none", c)
		}
	}
	rec := postView(t, r, id, key, "/contacto", "", true)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("ingest other path = %d, want 204", rec.Code)
	}

	var cells, total int
	err := db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(views),0) FROM day_stat WHERE site_id = ?`, id).
		Scan(&cells, &total)
	if err != nil {
		t.Fatalf("read aggregates: %v", err)
	}
	// Two paths, one cell each; three views on one, one on the other.
	// No per-view row exists anywhere: 2 rows hold all 4 views.
	if cells != 2 || total != 4 {
		t.Fatalf("cells=%d total=%d, want cells=2 total=4", cells, total)
	}
}

func TestIngestAcceptsKeyInBodyForBeacons(t *testing.T) {
	r, _, _ := testRouterDev(t)
	id, key := createSite(t, r, "beacon.example.com")
	// sendBeacon cannot set headers: key travels in the body only.
	rec := postView(t, r, id, key, "/", "", false)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("ingest with body-only key = %d, want 204: %s", rec.Code, rec.Body.String())
	}
}

func TestIngestAuth(t *testing.T) {
	r, _, _ := testRouterDev(t)
	id, key := createSite(t, r, "auth.example.com")

	cases := map[string][3]string{
		"no key at all":        {id, "", "/"},
		"wrong key":            {id, "0badkey", "/"},
		"right key wrong site": {"00000000-0000-0000-0000-000000000000", key, "/"},
		"missing sid":          {"", key, "/"},
	}
	for name, c := range cases {
		rec := postView(t, r, c[0], c[1], c[2], "", true)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s = %d, want 401", name, rec.Code)
		}
		var body map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["code"] != "invalid_site_key" {
			t.Fatalf("%s body = %s, want code invalid_site_key", name, rec.Body.String())
		}
		if c := rec.Header().Get("Set-Cookie"); c != "" {
			t.Fatalf("%s sets cookie %q, want none", name, c)
		}
	}
}

func TestIngestBadJSON(t *testing.T) {
	r, _, _ := testRouterDev(t)
	req := httptest.NewRequest(http.MethodPost, "/a/e", strings.NewReader(`{oops`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad JSON = %d, want 400", rec.Code)
	}
}

func TestIngestRateLimitedPerKey(t *testing.T) {
	r, cfg, db := testRouterDev(t)
	cfg.RateLimitPerMin = 3
	// The limiter reads the budget at router construction; rebuild with it.
	// Same database, so sites carry over.
	r = handlers.NewRouter(cfg, db, auth.NewAuthService(cfg, db), nil, nil)
	id, key := createSite(t, r, "limited.example.com")
	for i := 0; i < 3; i++ {
		if rec := postView(t, r, id, key, "/", "", true); rec.Code != http.StatusNoContent {
			t.Fatalf("ingest %d = %d, want 204", i, rec.Code)
		}
	}
	rec := postView(t, r, id, key, "/", "", true)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("over budget = %d, want 429", rec.Code)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["code"] != "rate_limited" {
		t.Fatalf("429 body = %s, want code rate_limited", rec.Body.String())
	}
}

func TestNormalizePath(t *testing.T) {
	cases := []struct {
		in         string
		allowQuery bool
		want       string
	}{
		{"", false, "/"},
		{"/", false, "/"},
		{"/precios/", false, "/precios"},
		{"/a?utm_source=x&id=7", false, "/a"},
		{"/a?utm_source=x&id=7", true, "/a?id=7"},
		{"/a?UTM_MEDIUM=email&q=hola", true, "/a?q=hola"},
		{"/a?fbclid=abc", true, "/a"},
		{"/blog/?p=2", true, "/blog?p=2"},
		{"/blog///", false, "/blog"},
		{"/a?utm_source=" + strings.Repeat("x", 600) + "&id=7", true, "/a?id=7"},
		{"/a#frag", false, "/a"},
		{"https://evil.example/full", false, "/"},
		{"/" + strings.Repeat("x", 600), false, "/" + strings.Repeat("x", 499)},
	}
	for _, c := range cases {
		if got := services.NormalizePath(c.in, c.allowQuery); got != c.want {
			t.Fatalf("NormalizePath(%q, %v) = %q, want %q", c.in, c.allowQuery, got, c.want)
		}
	}
}

func TestRefHost(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", ""},
		{"https://Example.COM/article?q=1", "example.com"},
		{"http://blog.example.com:8080/x", "blog.example.com"},
		{"not a url at all", ""},
	}
	for _, c := range cases {
		if got := services.RefHost(c.in); got != c.want {
			t.Fatalf("RefHost(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestIngestEndToEndStripping(t *testing.T) {
	r, cfg, db := testRouterDev(t)
	cfg.AllowQuerystring = false
	id, key := createSite(t, r, "strip.example.com")

	rec := postView(t, r, id, key, "/oferta?utm_source=news&id=7", "https://Search.Example.COM/q?q=x", true)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("ingest = %d, want 204: %s", rec.Code, rec.Body.String())
	}
	var path, ref string
	err := db.QueryRow(`SELECT path, ref_host FROM day_stat WHERE site_id = ?`, id).Scan(&path, &ref)
	if err != nil {
		t.Fatalf("read cell: %v", err)
	}
	if path != "/oferta" {
		t.Fatalf("stored path = %q, want %q (trackers stripped, query dropped)", path, "/oferta")
	}
	if ref != "search.example.com" {
		t.Fatalf("stored ref = %q, want host only", ref)
	}
}

func TestIngestTransientDBErrorDoesNotPoisonNegativeCache(t *testing.T) {
	cfg := config.Load()
	cfg.DevMode = true
	cfg.SiteKeyPepper = "test-pepper"
	cfg.DBPath = filepath.Join(t.TempDir(), "transient.db")
	db, err := database.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	site, key, err := database.CreateSite(db, "transient.example.com", "dev-user", cfg.SiteKeyPepper)
	if err != nil {
		t.Fatalf("create site: %v", err)
	}
	keyCache := services.NewKeyCache(100)
	r := handlers.NewRouter(cfg, db, auth.NewAuthService(cfg, db), nil, keyCache)

	// Simulate transient DB unavailability before key is cached.
	db.Close()
	rec := postView(t, r, site.ID, key, "/", "", true)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("ingest on DB failure = %d, want 503: %s", rec.Code, rec.Body.String())
	}
	if keyCache.IsNegative(database.KeyHash(cfg.SiteKeyPepper, key)) {
		t.Fatalf("transient DB failure must NOT populate negative cache")
	}
}

func TestPerSiteRateLimitOverride(t *testing.T) {
	cfg := config.Load()
	cfg.DevMode = true
	cfg.RateLimitPerMin = 100
	cfg.SiteKeyPepper = "test-pepper"
	cfg.DBPath = filepath.Join(t.TempDir(), "ratelimit_override.db")
	db, err := database.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	site, key, err := database.CreateSiteWithOwner(db, "customlimit.example.com", "sub-1", "user", cfg.SiteKeyPepper, 2)
	if err != nil {
		t.Fatalf("create site: %v", err)
	}
	keyCache := services.NewKeyCache(100)
	r := handlers.NewRouter(cfg, db, auth.NewAuthService(cfg, db), nil, keyCache)

	for i := 0; i < 2; i++ {
		if rec := postView(t, r, site.ID, key, "/", "", true); rec.Code != http.StatusNoContent {
			t.Fatalf("ingest %d = %d, want 204", i, rec.Code)
		}
	}
	if rec := postView(t, r, site.ID, key, "/", "", true); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("3rd ingest with per-site limit 2 = %d, want 429", rec.Code)
	}
}

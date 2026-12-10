package tests

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ulzuhan/analyticsdrop/internal/auth"
	"github.com/Ulzuhan/analyticsdrop/internal/config"
	"github.com/Ulzuhan/analyticsdrop/internal/database"
	"github.com/Ulzuhan/analyticsdrop/internal/handlers"
	"github.com/Ulzuhan/analyticsdrop/internal/services"
)

func TestDashboardRequiresAuthWithoutDevMode(t *testing.T) {
	r := testRouter(t) // DevMode off, OIDC unset
	req := httptest.NewRequest(http.MethodGet, "/s/", nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("dashboard without IdP = %d, want 401 (never an open panel)", rec.Code)
	}
}

func TestSitesCRUD(t *testing.T) {
	r, _, db := testRouterDev(t)

	rec := doJSON(t, r, http.MethodPost, "/s/", map[string]string{"domain": "  HTTPS://Tienda.Example.COM/tienda "})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	var created map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("create body is not JSON: %v", err)
	}
	if created["domain"] != "tienda.example.com" {
		t.Fatalf("domain = %q, want normalized tienda.example.com", created["domain"])
	}
	if len(created["write_key"]) != 64 {
		t.Fatalf("write_key length = %d, want 64 hex chars", len(created["write_key"]))
	}
	if !strings.Contains(created["note"], "once") {
		t.Fatalf("create should warn the key is shown once: %v", created)
	}
	id := created["id"]

	siteRow, err := database.GetSite(db, id)
	if err != nil {
		t.Fatalf("get created site: %v", err)
	}
	if siteRow.CreatedBy != "dev-user" {
		t.Fatalf("site created_by = %q, want dev-user", siteRow.CreatedBy)
	}

	// Duplicate domain is a conflict, not a second site.
	rec = doJSON(t, r, http.MethodPost, "/s/", map[string]string{"domain": "tienda.example.com"})
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate = %d, want 409", rec.Code)
	}

	// Bad domain is refused.
	rec = doJSON(t, r, http.MethodPost, "/s/", map[string]string{"domain": "not a domain at all!!!"})
	// spaces fail normalization (no dot) -> 400. If it passed, it must not
	// equal an existing site.
	if rec.Code != http.StatusBadRequest && rec.Code != http.StatusConflict {
		t.Fatalf("bad domain = %d, want 400 or 409", rec.Code)
	}

	// List shows it; the key is nowhere in the list.
	req := httptest.NewRequest(http.MethodGet, "/s/", nil)
	listRec := httptest.NewRecorder()
	r.ServeHTTP(listRec, req)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list = %d, want 200", listRec.Code)
	}
	if !strings.Contains(listRec.Body.String(), "tienda.example.com") {
		t.Fatalf("list should contain the domain: %s", listRec.Body.String())
	}
	if strings.Contains(listRec.Body.String(), created["write_key"]) {
		t.Fatalf("list leaks the write key")
	}

	// Detail shows the domain and a zeroed series.
	req = httptest.NewRequest(http.MethodGet, "/s/"+id, nil)
	detRec := httptest.NewRecorder()
	r.ServeHTTP(detRec, req)
	if detRec.Code != http.StatusOK {
		t.Fatalf("detail = %d, want 200: %s", detRec.Code, detRec.Body.String())
	}
	if !strings.Contains(detRec.Body.String(), "0 views") {
		t.Fatalf("fresh site should show 0 views: %s", detRec.Body.String())
	}

	// Also test JSON Accept support on list & detail.
	req = httptest.NewRequest(http.MethodGet, "/s/", nil)
	req.Header.Set("Accept", "application/json")
	listJSONRec := httptest.NewRecorder()
	r.ServeHTTP(listJSONRec, req)
	if listJSONRec.Code != http.StatusOK || !strings.Contains(listJSONRec.Body.String(), `"tienda.example.com"`) {
		t.Fatalf("JSON list = %d %s", listJSONRec.Code, listJSONRec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/s/"+id+"?from=7", nil)
	req.Header.Set("Accept", "application/json")
	detJSONRec := httptest.NewRecorder()
	r.ServeHTTP(detJSONRec, req)
	if detJSONRec.Code != http.StatusOK || !strings.Contains(detJSONRec.Body.String(), `"stats"`) {
		t.Fatalf("JSON detail = %d %s", detJSONRec.Code, detJSONRec.Body.String())
	}

	// Delete, then detail is 404.
	req = httptest.NewRequest(http.MethodDelete, "/s/"+id, nil)
	delRec := httptest.NewRecorder()
	r.ServeHTTP(delRec, req)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("delete = %d, want 204", delRec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "/s/"+id, nil)
	gone := httptest.NewRecorder()
	r.ServeHTTP(gone, req)
	if gone.Code != http.StatusNotFound {
		t.Fatalf("detail after delete = %d, want 404", gone.Code)
	}
}

func TestDetailReflectsIngest(t *testing.T) {
	r, _, _ := testRouterDev(t)
	id, key := createSite(t, r, "shop.example.com")
	for i := 0; i < 5; i++ {
		if rec := postView(t, r, id, key, "/", "", true); rec.Code != http.StatusNoContent {
			t.Fatalf("ingest = %d, want 204", rec.Code)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/s/"+id+"?from=7", nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("detail = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "5 views") {
		t.Fatalf("detail should show 5 views: %s", rec.Body.String())
	}
}

func TestRetentionDeletesExpiredCells(t *testing.T) {
	_, _, db := testRouterDev(t)
	s, _, err := database.CreateSite(db, "old.example.com", "", "test-pepper")
	if err != nil {
		t.Fatalf("seed site: %v", err)
	}
	oldDay := time.Now().UTC().AddDate(0, 0, -400).Format("2006-01-02")
	today := time.Now().UTC().Format("2006-01-02")
	if _, err := db.Exec(`INSERT INTO day_stat(site_id, day, path, ref_host, country, views)
		VALUES(?, ?, '/', '', '', 10)`, s.ID, oldDay); err != nil {
		t.Fatalf("seed old cell: %v", err)
	}
	if err := database.RecordView(db, s.ID, today, "/", "", ""); err != nil {
		t.Fatalf("seed live cell: %v", err)
	}
	n, err := database.PruneOld(db, 365, time.Now())
	if err != nil {
		t.Fatalf("prune: %v", err)
	}
	if n != 1 {
		t.Fatalf("pruned = %d, want 1 (only the expired cell)", n)
	}
	var left int
	if err := db.QueryRow(`SELECT COUNT(*) FROM day_stat WHERE site_id = ?`, s.ID).Scan(&left); err != nil {
		t.Fatalf("count: %v", err)
	}
	if left != 1 {
		t.Fatalf("cells left = %d, want 1 (the live one)", left)
	}

	// Also test PruneExpiredAuth deletes expired sessions and JTIs.
	past := time.Now().Unix() - 100
	future := time.Now().Unix() + 1000
	if _, err := db.Exec(`INSERT INTO oidc_sessions(id, subject, sid, username, access_token, expires_at)
		VALUES ('s-old', 'sub-old', 'sid-old', 'user-old', 'tok', ?)`, past); err != nil {
		t.Fatalf("seed expired session: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO oidc_sessions(id, subject, sid, username, access_token, expires_at)
		VALUES ('s-live', 'sub-live', 'sid-live', 'user-live', 'tok', ?)`, future); err != nil {
		t.Fatalf("seed live session: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO oidc_logout_jtis(jti, expires_at) VALUES ('jti-old', ?)`, past); err != nil {
		t.Fatalf("seed expired jti: %v", err)
	}
	nAuth, err := database.PruneExpiredAuth(db, time.Now())
	if err != nil {
		t.Fatalf("prune expired auth: %v", err)
	}
	if nAuth != 2 {
		t.Fatalf("pruned auth = %d, want 2 (1 session + 1 jti)", nAuth)
	}
	var sessLeft int
	if err := db.QueryRow(`SELECT COUNT(*) FROM oidc_sessions`).Scan(&sessLeft); err != nil || sessLeft != 1 {
		t.Fatalf("sessions left = %d, want 1", sessLeft)
	}
}

func TestSecurityHeadersAndCSRFProtection(t *testing.T) {
	r, _, _ := testRouterDev(t)
	id, key := createSite(t, r, "sec.example.com")

	// Security headers on HTML routes
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/s/", nil))
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing X-Content-Type-Options: %v", rec.Header())
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing X-Frame-Options: %v", rec.Header())
	}
	if rec.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("missing Referrer-Policy: %v", rec.Header())
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("missing CSP: %v", rec.Header())
	}

	// Cross-site requests to admin/logout routes must be rejected with 403
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/s/"},
		{http.MethodDelete, "/s/" + id},
		{http.MethodPost, "/auth/logout"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{"domain":"evil.com"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		req.Header.Set("Origin", "https://evil.example")
		res := httptest.NewRecorder()
		r.ServeHTTP(res, req)
		if res.Code != http.StatusForbidden {
			t.Fatalf("cross-site %s %s = %d, want 403", tc.method, tc.path, res.Code)
		}
	}

	// Cross-site ingest (/a/e) MUST remain allowed
	ingReq := httptest.NewRequest(http.MethodPost, "/a/e", strings.NewReader(`{"sid":"`+id+`","key":"`+key+`","path":"/"}`))
	ingReq.Header.Set("Content-Type", "application/json")
	ingReq.Header.Set("Sec-Fetch-Site", "cross-site")
	ingReq.Header.Set("Origin", "https://sec.example.com")
	ingRes := httptest.NewRecorder()
	r.ServeHTTP(ingRes, ingReq)
	if ingRes.Code != http.StatusNoContent {
		t.Fatalf("cross-site ingest = %d, want 204", ingRes.Code)
	}
}

func TestSitesCreateDoesNotLeakInternalDBErrors(t *testing.T) {
	r, _, db := testRouterDev(t)
	db.Close()

	rec := doJSON(t, r, http.MethodPost, "/s/", map[string]string{"domain": "closed-db.example.com"})
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("create with closed DB = %d, want 500: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "database is closed") || strings.Contains(rec.Body.String(), "sql:") {
		t.Fatalf("500 response leaked internal DB error: %s", rec.Body.String())
	}
}

func TestRotateWriteKeyAndDeleteForm(t *testing.T) {
	r, _, _ := testRouterDev(t)
	id, oldKey := createSite(t, r, "rotate.example.com")

	if rec := postView(t, r, id, oldKey, "/p1", "", true); rec.Code != http.StatusNoContent {
		t.Fatalf("initial ingest = %d, want 204", rec.Code)
	}

	rotRec := doJSON(t, r, http.MethodPost, "/s/"+id+"/rotate-key", nil)
	if rotRec.Code != http.StatusOK {
		t.Fatalf("rotate = %d, want 200: %s", rotRec.Code, rotRec.Body.String())
	}
	var rotated map[string]string
	if err := json.Unmarshal(rotRec.Body.Bytes(), &rotated); err != nil {
		t.Fatalf("rotate JSON: %v", err)
	}
	newKey := rotated["write_key"]
	if len(newKey) != 64 || newKey == oldKey {
		t.Fatalf("unexpected rotated key: %q", newKey)
	}

	// Old key must fail immediately (cache evicted).
	if rec := postView(t, r, id, oldKey, "/p2", "", true); rec.Code != http.StatusUnauthorized {
		t.Fatalf("ingest with old key = %d, want 401", rec.Code)
	}
	// New key works and preserves prior views.
	if rec := postView(t, r, id, newKey, "/p2", "", true); rec.Code != http.StatusNoContent {
		t.Fatalf("ingest with new key = %d, want 204", rec.Code)
	}
	detRec := doJSONHeaders(t, r, http.MethodGet, "/s/"+id+"?from=7", nil, map[string]string{"Accept": "application/json"})
	if detRec.Code != http.StatusOK || !strings.Contains(detRec.Body.String(), `"total":2`) {
		t.Fatalf("stats after key rotation = %d %s, want total:2", detRec.Code, detRec.Body.String())
	}

	// UI delete form redirects 303 to /s/.
	delRec := httptest.NewRecorder()
	r.ServeHTTP(delRec, httptest.NewRequest(http.MethodPost, "/s/"+id+"/delete", nil))
	if delRec.Code != http.StatusSeeOther || delRec.Header().Get("Location") != "/s/" {
		t.Fatalf("POST /s/%s/delete = %d (%q), want 303 -> /s/", id, delRec.Code, delRec.Header().Get("Location"))
	}
}

func TestReadyzPrivacyRedirectAndChrome(t *testing.T) {
	r, cfg, db := testRouterDev(t)

	// Index has no stray backtick and hides the family chrome by default.
	idxRec := httptest.NewRecorder()
	r.ServeHTTP(idxRec, httptest.NewRequest(http.MethodGet, "/", nil))
	if idxRec.Code != http.StatusOK || strings.Contains(idxRec.Body.String(), "`data-sid") {
		t.Fatalf("index HTML invalid or has stray backtick: %s", idxRec.Body.String())
	}
	if strings.Contains(idxRec.Body.String(), `id="kc-app-switcher"`) || strings.Contains(idxRec.Body.String(), `class="ftr-nav"`) {
		t.Fatalf("the family chrome should be off by default")
	}

	// /s and /privacy redirect to trailing slash.
	for _, p := range []string{"/s", "/privacy"} {
		red := httptest.NewRecorder()
		r.ServeHTTP(red, httptest.NewRequest(http.MethodGet, p, nil))
		if red.Code != http.StatusMovedPermanently || red.Header().Get("Location") != p+"/" {
			t.Fatalf("%s redirect = %d (%q), want 301 -> %s/", p, red.Code, red.Header().Get("Location"), p)
		}
	}

	// /privacy/ HTML & JSON.
	privHTML := httptest.NewRecorder()
	r.ServeHTTP(privHTML, httptest.NewRequest(http.MethodGet, "/privacy/", nil))
	if privHTML.Code != http.StatusOK || !strings.Contains(privHTML.Body.String(), "site_id") {
		t.Fatalf("/privacy/ HTML = %d", privHTML.Code)
	}
	privJSON := doJSONHeaders(t, r, http.MethodGet, "/privacy/", nil, map[string]string{"Accept": "application/json"})
	if privJSON.Code != http.StatusOK || !strings.Contains(privJSON.Body.String(), `"cookies":false`) {
		t.Fatalf("/privacy/ JSON = %d %s", privJSON.Code, privJSON.Body.String())
	}

	// The family chrome renders when enabled, and AccountURL in the dashboard header.
	cfg.FooterLinks = true
	cfg.AccountURL = "https://account.example.invalid"
	idx2 := httptest.NewRecorder()
	r.ServeHTTP(idx2, httptest.NewRequest(http.MethodGet, "/", nil))
	if !strings.Contains(idx2.Body.String(), `id="kc-app-switcher"`) || !strings.Contains(idx2.Body.String(), `class="ftr-nav"`) {
		t.Fatalf("enabled family chrome missing: %s", idx2.Body.String())
	}
	dash := httptest.NewRecorder()
	r.ServeHTTP(dash, httptest.NewRequest(http.MethodGet, "/s/", nil))
	if !strings.Contains(dash.Body.String(), "https://account.example.invalid") {
		t.Fatalf("dashboard lacks the account link: %s", dash.Body.String())
	}

	// /readyz returns 200 while open, 503 when DB is closed.
	rzOK := httptest.NewRecorder()
	r.ServeHTTP(rzOK, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rzOK.Code != http.StatusOK || !strings.Contains(rzOK.Body.String(), `"sqlite":"ready"`) {
		t.Fatalf("/readyz open = %d %s", rzOK.Code, rzOK.Body.String())
	}
	db.Close()
	rzDown := httptest.NewRecorder()
	r.ServeHTTP(rzDown, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rzDown.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz closed DB = %d, want 503", rzDown.Code)
	}
}

func TestMultiTenantIsolationQuotaAndOwnerDelete(t *testing.T) {
	fp := newFakeProvider(t)
	fp.groups = []string{"analyticsdrop"}

	cfg := config.Load()
	cfg.DevMode = false
	cfg.AccessMode = "multi"
	cfg.MaxSitesPerUser = 2
	cfg.OIDCIssuerURL = fp.url()
	cfg.OIDCClientID = "test-client"
	cfg.OIDCClientSecret = "test-secret"
	cfg.OIDCRedirectURI = "http://localhost:3469/auth/callback"
	cfg.AdminGroup = "ops-admins"
	cfg.RequiredGroup = "analyticsdrop"
	cfg.DBPath = filepath.Join(t.TempDir(), "multi.db")
	db, err := database.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	keyCache := services.NewKeyCache(100)
	r := handlers.NewRouter(cfg, db, auth.NewAuthService(cfg, db), nil, keyCache)

	// User A logs in and creates 2 sites (hits quota on 3rd).
	fp.sub, fp.username = "sub-alice", "alice"
	cookieA := loginFlow(t, r, fp)

	createAs := func(cookie, domain string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/s/", strings.NewReader(`{"domain":"`+domain+`"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Cookie", cookie)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}
	c1 := createAs(cookieA, "alice1.example.com")
	if c1.Code != http.StatusCreated {
		t.Fatalf("alice create 1 = %d %s", c1.Code, c1.Body.String())
	}
	var s1 map[string]string
	_ = json.Unmarshal(c1.Body.Bytes(), &s1)

	if c2 := createAs(cookieA, "alice2.example.com"); c2.Code != http.StatusCreated {
		t.Fatalf("alice create 2 = %d", c2.Code)
	}
	if c3 := createAs(cookieA, "alice3.example.com"); c3.Code != http.StatusForbidden {
		t.Fatalf("alice over quota = %d, want 403", c3.Code)
	}

	// User B logs in: cannot see Alice's sites, gets 404 on detail/rotate/delete, gets 403 on owner delete.
	fp.sub, fp.username = "sub-bob", "bob"
	fp.accessToken = ""
	cookieB := loginFlow(t, r, fp)

	listB := authed(t, r, http.MethodGet, "/s/", cookieB)
	if listB.Code != http.StatusOK || strings.Contains(listB.Body.String(), "alice1.example.com") {
		t.Fatalf("bob saw alice's site: %d %s", listB.Code, listB.Body.String())
	}
	if rec := authed(t, r, http.MethodGet, "/s/"+s1["id"], cookieB); rec.Code != http.StatusNotFound {
		t.Fatalf("bob detail alice = %d, want 404", rec.Code)
	}
	if rec := authed(t, r, http.MethodPost, "/s/"+s1["id"]+"/rotate-key", cookieB); rec.Code != http.StatusNotFound {
		t.Fatalf("bob rotate alice = %d, want 404", rec.Code)
	}
	if rec := authed(t, r, http.MethodDelete, "/s/"+s1["id"], cookieB); rec.Code != http.StatusNotFound {
		t.Fatalf("bob delete alice = %d, want 404", rec.Code)
	}
	if rec := authed(t, r, http.MethodDelete, "/s/owner/sub-alice", cookieB); rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin owner delete = %d, want 403", rec.Code)
	}

	// Admin logs in: sees all sites and can delete all of Alice's sites by sub.
	fp.sub, fp.username = "sub-admin", "admin"
	fp.groups = []string{"analyticsdrop", "ops-admins"}
	cookieAdmin := loginFlow(t, r, fp)

	listAdmin := authed(t, r, http.MethodGet, "/s/", cookieAdmin)
	if listAdmin.Code != http.StatusOK || !strings.Contains(listAdmin.Body.String(), "alice1.example.com") {
		t.Fatalf("admin should see alice's sites: %d", listAdmin.Code)
	}
	delOwner := authed(t, r, http.MethodDelete, "/s/owner/sub-alice", cookieAdmin)
	if delOwner.Code != http.StatusOK || !strings.Contains(delOwner.Body.String(), `"deleted":2`) {
		t.Fatalf("admin owner delete = %d %s, want deleted:2", delOwner.Code, delOwner.Body.String())
	}
}

func TestMigrateAddsDualModeColumnsToLegacyDB(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy.db")
	db, err := database.Open(dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	// Simulate pre-v0.4.0 site table without owner_sub or rate_limit_per_min.
	if _, err := db.Exec(`DROP TABLE day_stat; DROP TABLE site;
		CREATE TABLE site (
			id TEXT PRIMARY KEY, domain TEXT UNIQUE NOT NULL,
			write_key_hash TEXT UNIQUE NOT NULL, created_by TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL
		);`); err != nil {
		t.Fatalf("create legacy site table: %v", err)
	}
	if err := db.Migrate(); err != nil {
		t.Fatalf("re-migrate legacy DB: %v", err)
	}
	db.Close()

	db2, err := database.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen migrated DB: %v", err)
	}
	defer db2.Close()
	if _, _, err := database.CreateSiteWithOwner(db2, "migrated.example.com", "sub-1", "alice", "pepper", 60); err != nil {
		t.Fatalf("insert into migrated DB: %v", err)
	}
}

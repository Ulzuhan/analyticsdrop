package tests

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Ulzuhan/analyticsdrop/internal/config"
	"github.com/Ulzuhan/analyticsdrop/internal/services"
)

// An empty groups claim in UserInfo is the provider saying "no groups": it
// must not fall back to the groups the access token carried at sign-in.
func TestEmptyUserInfoGroupsAreAuthoritative(t *testing.T) {
	fp := newFakeProviderES256(t)
	fp.groups = []string{"analyticsdrop", "ops-admins"}
	fp.accessToken = fp.mintAccessTokenWithGroups(fp.sub, fp.groups)
	r, _, _ := oidcRouter(t, fp, "ops-admins", "analyticsdrop")
	cookie := loginFlow(t, r, fp)
	if rec := authed(t, r, http.MethodGet, "/s/", cookie); rec.Code != http.StatusOK {
		t.Fatalf("dashboard before removal = %d, want 200", rec.Code)
	}
	fp.mu.Lock()
	fp.groups = []string{}
	fp.mu.Unlock()
	if rec := authed(t, r, http.MethodGet, "/s/", cookie); rec.Code != http.StatusUnauthorized {
		t.Fatalf("dashboard after removal with groups [] in UserInfo = %d, want 401", rec.Code)
	}
}

// A lookup that read the database before a rotation or deletion must not
// cache what it read; one that saw no eviction is cached as before.
func TestKeyCacheSkipsLookupsThatRaceAnEviction(t *testing.T) {
	kc := services.NewKeyCache(10)
	before := kc.Generation()
	kc.EvictSite("site-1")
	if kc.SetWithLimitAt(before, "old-hash", "site-1", 0) {
		t.Fatal("a lookup older than the eviction was cached")
	}
	if _, ok := kc.Get("old-hash"); ok {
		t.Fatal("the rotated key is in the cache")
	}
	now := kc.Generation()
	if !kc.SetWithLimitAt(now, "new-hash", "site-1", 30) {
		t.Fatal("a current lookup was not cached")
	}
	if id, limit, ok := kc.GetWithLimit("new-hash"); !ok || id != "site-1" || limit != 30 {
		t.Fatalf("cached lookup = %q %d %v", id, limit, ok)
	}
}

// ANALYTICSDROP_MAX_CELLS_PER_SITE=0 turns the per-site cap off instead of
// shrinking it to one cell, which made ingest answer 503.
func TestMaxCellsPerSiteZeroMeansNoPerSiteCap(t *testing.T) {
	t.Setenv("ANALYTICSDROP_MAX_CELLS_PER_SITE", "0")
	cfg := config.Load()
	if cfg.MaxCellsPerSite != 0 {
		t.Fatalf("MaxCellsPerSite = %d, want 0", cfg.MaxCellsPerSite)
	}
	_, _, db := testRouterDev(t)
	ctx, cancel := context.WithCancel(context.Background())
	flusher := services.NewBatchFlusherWithLimits(ctx, db, time.Hour, 1000, 100, cfg.MaxCellsPerSite)
	t.Cleanup(func() { cancel(); flusher.Close() })
	for _, path := range []string{"/a", "/b", "/c", "/d", "/e"} {
		if err := flusher.Record("site-1", "2026-12-10", path, "", ""); err != nil {
			t.Fatalf("record %s with no per-site cap: %v", path, err)
		}
	}
}

// /readyz reads the schema's tables, so a database that lost them is not ready.
func TestReadyzReadsTheSchema(t *testing.T) {
	r, _, db := testRouterDev(t)
	if rec := doJSON(t, r, http.MethodGet, "/readyz", nil); rec.Code != http.StatusOK {
		t.Fatalf("/readyz = %d, want 200", rec.Code)
	}
	if _, err := db.Exec(`DROP TABLE day_stat`); err != nil {
		t.Fatalf("drop: %v", err)
	}
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz without day_stat = %d, want 503", rec.Code)
	}
}

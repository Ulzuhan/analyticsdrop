package tests

import (
	"net/http"
	"testing"
	"time"
)

// TestRouterIntegration_FlusherBatchDrain verifies that views ingested through the HTTP router
// are buffered in-memory by BatchFlusher and only committed to SQLite upon a flush event.
func TestRouterIntegration_FlusherBatchDrain(t *testing.T) {
	r, _, db, flusher, _ := testRouterWithFlusher(t)
	id, key := createSite(t, r, "batch-drain.example.com")

	// Ingest views across 3 paths
	paths := []string{"/home", "/about", "/pricing"}
	for _, p := range paths {
		for i := 0; i < 3; i++ {
			rec := postView(t, r, id, key, p, "https://google.com", true)
			if rec.Code != http.StatusNoContent {
				t.Fatalf("ingest %s = %d, want 204: %s", p, rec.Code, rec.Body.String())
			}
		}
	}

	// Before flush, the database should have 0 day_stat rows for this site
	var preFlushCount int
	err := db.QueryRow(`SELECT COUNT(*) FROM day_stat WHERE site_id = ?`, id).Scan(&preFlushCount)
	if err != nil {
		t.Fatalf("query pre-flush: %v", err)
	}
	if preFlushCount != 0 {
		t.Fatalf("expected 0 cells in DB before flush, found %d", preFlushCount)
	}

	// Trigger manual flush
	flushFlusher(t, flusher)

	// After flush, database must contain exactly 3 cells with total 9 views
	var cells, totalViews int
	err = db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(views), 0) FROM day_stat WHERE site_id = ?`, id).
		Scan(&cells, &totalViews)
	if err != nil {
		t.Fatalf("query post-flush: %v", err)
	}
	if cells != 3 || totalViews != 9 {
		t.Fatalf("post-flush: cells=%d total=%d, want cells=3 total=9", cells, totalViews)
	}
}

// TestRouterIntegration_PeriodicFlushDrain verifies that BatchFlusher background ticker
// periodically drains in-memory views to SQLite without manual flush intervention.
func TestRouterIntegration_PeriodicFlushDrain(t *testing.T) {
	// Set 25ms flush interval
	r, _, db, _, _ := testRouterWithServices(t, 25*time.Millisecond, 500)
	id, key := createSite(t, r, "periodic.example.com")

	for i := 0; i < 5; i++ {
		rec := postView(t, r, id, key, "/tick", "", true)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("ingest = %d, want 204", rec.Code)
		}
	}

	// Wait up to 500ms for background periodic flush ticker to fire
	deadline := time.Now().Add(500 * time.Millisecond)
	var totalViews int
	for time.Now().Before(deadline) {
		_ = db.QueryRow(`SELECT COALESCE(SUM(views), 0) FROM day_stat WHERE site_id = ?`, id).Scan(&totalViews)
		if totalViews == 5 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	if totalViews != 5 {
		t.Fatalf("periodic flush did not write views to DB: got %d, want 5", totalViews)
	}
}

// TestRouterIntegration_CapacityTriggeredFlush verifies that BatchFlusher triggers an immediate
// background flush when the in-memory distinct cell count reaches maxItems, well before the ticker.
func TestRouterIntegration_CapacityTriggeredFlush(t *testing.T) {
	// Set long ticker (10s) and small capacity (3 distinct cells)
	r, _, db, _, _ := testRouterWithServices(t, 10*time.Second, 3)
	id, key := createSite(t, r, "capacity.example.com")

	// Ingest 3 distinct paths to hit maxItems threshold
	paths := []string{"/path-1", "/path-2", "/path-3"}
	for _, p := range paths {
		rec := postView(t, r, id, key, p, "", true)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("ingest %s = %d, want 204", p, rec.Code)
		}
	}

	// Wait briefly for channel flush signal to execute in background
	deadline := time.Now().Add(500 * time.Millisecond)
	var cells int
	for time.Now().Before(deadline) {
		_ = db.QueryRow(`SELECT COUNT(*) FROM day_stat WHERE site_id = ?`, id).Scan(&cells)
		if cells == 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	if cells != 3 {
		t.Fatalf("capacity-triggered flush failed: got %d cells in DB, want 3", cells)
	}
}

// TestRouterIntegration_KeyCachePositiveAndNegativeHits verifies KeyCache integration:
// 1. Positive hit caching: first request caches key -> siteID, subsequent requests bypass DB query.
// 2. Negative hit caching: bogus key caches negative hit, blocking DB query on repeat attacks.
// 3. Site deletion cache invalidation: deleting site purges entry from KeyCache.
func TestRouterIntegration_KeyCachePositiveAndNegativeHits(t *testing.T) {
	r, _, _, _, keyCache := testRouterWithFlusher(t)

	if keyCache.Len() != 0 || keyCache.NegLen() != 0 {
		t.Fatalf("initial cache not empty: positive=%d negative=%d", keyCache.Len(), keyCache.NegLen())
	}

	// 1. Positive caching
	id, key := createSite(t, r, "keycache-flow.example.com")

	rec := postView(t, r, id, key, "/page1", "", true)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("ingest positive = %d, want 204", rec.Code)
	}

	if keyCache.Len() != 1 {
		t.Fatalf("expected 1 positive cache entry, got %d", keyCache.Len())
	}

	// Repeat request should hit cache
	rec2 := postView(t, r, id, key, "/page1", "", true)
	if rec2.Code != http.StatusNoContent {
		t.Fatalf("second ingest positive = %d, want 204", rec2.Code)
	}

	// 2. Negative caching
	bogusKey := "bogus-key-1234567890abcdef"
	recBad := postView(t, r, id, bogusKey, "/page1", "", true)
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("ingest bogus = %d, want 401", recBad.Code)
	}

	if keyCache.NegLen() != 1 {
		t.Fatalf("expected 1 negative cache entry, got %d", keyCache.NegLen())
	}

	// Second bogus request hits negative cache
	recBad2 := postView(t, r, id, bogusKey, "/page1", "", true)
	if recBad2.Code != http.StatusUnauthorized {
		t.Fatalf("second ingest bogus = %d, want 401", recBad2.Code)
	}

	// 3. Site deletion invalidates positive cache entry
	delRec := doJSON(t, r, http.MethodDelete, "/s/"+id, nil)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("delete site = %d, want 204", delRec.Code)
	}

	if keyCache.Len() != 0 {
		t.Fatalf("expected keyCache to evict site on deletion, remaining=%d", keyCache.Len())
	}

	// Ingestion with old key now fails with 401
	recDeleted := postView(t, r, id, key, "/page1", "", true)
	if recDeleted.Code != http.StatusUnauthorized {
		t.Fatalf("ingest on deleted site = %d, want 401", recDeleted.Code)
	}
}

// TestRouterIntegration_ShutdownDrainAndPostShutdownFallback verifies:
// 1. flusher.Close() guarantees a final flush draining in-memory cells to SQLite.
// 2. Any subsequent ingestion requests through router fall back to direct-write rather than dropping metrics.
func TestRouterIntegration_ShutdownDrainAndPostShutdownFallback(t *testing.T) {
	r, _, db, flusher, _ := testRouterWithFlusher(t)
	id, key := createSite(t, r, "shutdown-drain.example.com")

	// Ingest 5 views before shutdown
	for i := 0; i < 5; i++ {
		rec := postView(t, r, id, key, "/pre-shutdown", "", true)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("pre-shutdown ingest = %d, want 204", rec.Code)
		}
	}

	// Graceful shutdown of flusher
	flusher.Close()

	// Verify all 5 views are drained to disk
	var preCloseViews int
	err := db.QueryRow(`SELECT COALESCE(SUM(views), 0) FROM day_stat WHERE site_id = ?`, id).Scan(&preCloseViews)
	if err != nil {
		t.Fatalf("query post-close: %v", err)
	}
	if preCloseViews != 5 {
		t.Fatalf("expected 5 views drained on shutdown, got %d", preCloseViews)
	}

	// Post-shutdown ingestion: router must still handle the request via fallback direct-write
	recPost := postView(t, r, id, key, "/post-shutdown", "", true)
	if recPost.Code != http.StatusNoContent {
		t.Fatalf("post-shutdown ingest = %d, want 204 (fallback direct write)", recPost.Code)
	}

	// Verify DB now holds 6 views across 2 distinct paths
	var cells, totalViews int
	err = db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(views), 0) FROM day_stat WHERE site_id = ?`, id).
		Scan(&cells, &totalViews)
	if err != nil {
		t.Fatalf("query post-fallback: %v", err)
	}
	if cells != 2 || totalViews != 6 {
		t.Fatalf("post-fallback: cells=%d total=%d, want cells=2 total=6", cells, totalViews)
	}
}

// TestRouterIntegration_SiteDeletionEvictsBufferedCells verifies that deleting a site
// evicts its pending cells from the BatchFlusher buffer, avoiding foreign key conflicts.
func TestRouterIntegration_SiteDeletionEvictsBufferedCells(t *testing.T) {
	r, _, db, flusher, _ := testRouterWithFlusher(t)
	siteA, keyA := createSite(t, r, "site-a.example.com")
	siteB, keyB := createSite(t, r, "site-b.example.com")

	// Ingest into buffer for both sites
	for i := 0; i < 4; i++ {
		postView(t, r, siteA, keyA, "/alpha", "", true)
		postView(t, r, siteB, keyB, "/beta", "", true)
	}

	// Delete siteA while its cells are pending in the flusher buffer
	delRec := doJSON(t, r, http.MethodDelete, "/s/"+siteA, nil)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("delete siteA = %d, want 204", delRec.Code)
	}

	// Flush flusher; should flush siteB without failing on siteA foreign key violation
	flushFlusher(t, flusher)

	// SiteB views should be in SQLite
	var viewsB int
	err := db.QueryRow(`SELECT COALESCE(SUM(views), 0) FROM day_stat WHERE site_id = ?`, siteB).Scan(&viewsB)
	if err != nil {
		t.Fatalf("query siteB views: %v", err)
	}
	if viewsB != 4 {
		t.Fatalf("expected 4 views for surviving siteB, got %d", viewsB)
	}

	// SiteA should have 0 views in DB
	var viewsA int
	err = db.QueryRow(`SELECT COUNT(*) FROM day_stat WHERE site_id = ?`, siteA).Scan(&viewsA)
	if err != nil {
		t.Fatalf("query siteA views: %v", err)
	}
	if viewsA != 0 {
		t.Fatalf("expected 0 views for deleted siteA, got %d", viewsA)
	}
}

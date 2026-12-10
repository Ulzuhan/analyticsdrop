package tests

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Ulzuhan/analyticsdrop/internal/auth"
	"github.com/Ulzuhan/analyticsdrop/internal/config"
	"github.com/Ulzuhan/analyticsdrop/internal/database"
	"github.com/Ulzuhan/analyticsdrop/internal/handlers"
	"github.com/Ulzuhan/analyticsdrop/internal/services"
)

func TestExtractCountry(t *testing.T) {
	tests := []struct {
		name          string
		trustedHeader string
		headers       map[string]string
		want          string
	}{
		{
			name:          "disabled when trusted header is empty",
			trustedHeader: "",
			headers:       map[string]string{"CF-IPCountry": "ES", "X-Country": "FR"},
			want:          "",
		},
		{
			name:          "no headers",
			trustedHeader: "CF-IPCountry",
			headers:       map[string]string{},
			want:          "",
		},
		{
			name:          "cf-ipcountry lowercase",
			trustedHeader: "CF-IPCountry",
			headers:       map[string]string{"CF-IPCountry": "es"},
			want:          "ES",
		},
		{
			name:          "x-country",
			trustedHeader: "X-Country",
			headers:       map[string]string{"X-Country": "FR"},
			want:          "FR",
		},
		{
			name:          "ignores untrusted header when another is configured",
			trustedHeader: "X-Country",
			headers:       map[string]string{"CF-IPCountry": "IT"},
			want:          "",
		},
		{
			name:          "unknown xx ignored",
			trustedHeader: "CF-IPCountry",
			headers:       map[string]string{"CF-IPCountry": "XX"},
			want:          "",
		},
		{
			name:          "tor t1 ignored",
			trustedHeader: "CF-IPCountry",
			headers:       map[string]string{"CF-IPCountry": "T1"},
			want:          "",
		},
		{
			name:          "unassigned zz qq aa ignored",
			trustedHeader: "CF-IPCountry",
			headers:       map[string]string{"CF-IPCountry": "ZZ"},
			want:          "",
		},
		{
			name:          "unassigned qq ignored",
			trustedHeader: "CF-IPCountry",
			headers:       map[string]string{"CF-IPCountry": "QQ"},
			want:          "",
		},
		{
			name:          "cloudfront-viewer-country",
			trustedHeader: "CloudFront-Viewer-Country",
			headers:       map[string]string{"CloudFront-Viewer-Country": "jp"},
			want:          "JP",
		},
		{
			name:          "x-vercel-ip-country",
			trustedHeader: "X-Vercel-IP-Country",
			headers:       map[string]string{"X-Vercel-IP-Country": "GB"},
			want:          "GB",
		},
		{
			name:          "invalid non-alpha",
			trustedHeader: "CF-IPCountry",
			headers:       map[string]string{"CF-IPCountry": "12"},
			want:          "",
		},
		{
			name:          "invalid length 3",
			trustedHeader: "CF-IPCountry",
			headers:       map[string]string{"CF-IPCountry": "ESP"},
			want:          "",
		},
		{
			name:          "whitespace trimmed",
			trustedHeader: "CF-IPCountry",
			headers:       map[string]string{"CF-IPCountry": " pt "},
			want:          "PT",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, _ := http.NewRequest(http.MethodPost, "/a/e", nil)
			for k, v := range tt.headers {
				req.Header.Set(k, v)
			}
			got := services.ExtractCountry(req, tt.trustedHeader)
			if got != tt.want {
				t.Errorf("ExtractCountry() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestKeyCache(t *testing.T) {
	kc := services.NewKeyCache(3)

	kc.Set("hash1", "siteA")
	kc.Set("hash2", "siteB")

	if id, ok := kc.Get("hash1"); !ok || id != "siteA" {
		t.Fatalf("Get(hash1) = %q, %v, want siteA, true", id, ok)
	}

	if _, ok := kc.Get("nonexistent"); ok {
		t.Fatalf("Get(nonexistent) expected false")
	}

	kc.EvictSite("siteA")
	if _, ok := kc.Get("hash1"); ok {
		t.Fatalf("Get(hash1) after EvictSite expected false")
	}
	if id, ok := kc.Get("hash2"); !ok || id != "siteB" {
		t.Fatalf("Get(hash2) should still exist, got %q, %v", id, ok)
	}

	// Test bounded size reset
	kc.Set("hash3", "siteC")
	kc.Set("hash4", "siteD")
	kc.Set("hash5", "siteE") // exceeds capacity 3, resets
	kc.Set("hash6", "siteF")

	// Verify it still works after reset
	if id, ok := kc.Get("hash6"); !ok || id != "siteF" {
		t.Fatalf("Get(hash6) after reset = %q, %v, want siteF, true", id, ok)
	}
}

func TestBatchFlusher(t *testing.T) {
	cfg := config.Load()
	cfg.DBPath = filepath.Join(t.TempDir(), "test.db")
	db, err := database.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	s, _, err := database.CreateSite(db, "example.com", "user@example.com", "pepper")
	if err != nil {
		t.Fatalf("create site: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Flusher with short interval
	flusher := services.NewBatchFlusher(ctx, db, 50*time.Millisecond, 100)
	defer flusher.Close()

	day := "2026-09-10"
	flusher.Record(s.ID, day, "/home", "google.com", "ES")
	flusher.Record(s.ID, day, "/home", "google.com", "ES")
	flusher.Record(s.ID, day, "/about", "direct", "FR")

	// Wait for periodic flush
	time.Sleep(150 * time.Millisecond)

	// Query stats
	stats, err := database.Stats(db, s.ID, 7, time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("stats: %v", err)
	}

	if stats.Total != 3 {
		t.Fatalf("total views = %d, want 3", stats.Total)
	}

	foundHome := false
	for _, p := range stats.TopPaths {
		if p.Label == "/home" && p.Views == 2 {
			foundHome = true
		}
	}
	if !foundHome {
		t.Fatalf("expected /home to have 2 views: %+v", stats.TopPaths)
	}

	foundES := false
	for _, c := range stats.TopCountries {
		if c.Label == "ES" && c.Views == 2 {
			foundES = true
		}
	}
	if !foundES {
		t.Fatalf("expected ES to have 2 views: %+v", stats.TopCountries)
	}
}

func TestIngestWithFlusherAndKeyCache(t *testing.T) {
	cfg := config.Load()
	cfg.DevMode = true
	cfg.SiteKeyPepper = "test-pepper"
	cfg.CountryHeader = "CF-IPCountry"
	cfg.DBPath = filepath.Join(t.TempDir(), "test.db")
	db, err := database.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	keyCache := services.NewKeyCache(100)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	flusher := services.NewBatchFlusher(ctx, db, 50*time.Millisecond, 100)
	defer flusher.Close()

	r := handlers.NewRouter(cfg, db, auth.NewAuthService(cfg, db), flusher, keyCache)

	siteID, writeKey := createSite(t, r, "buffered.example.com")

	// Check that key is not in cache yet
	keyHash := database.KeyHash(cfg.SiteKeyPepper, writeKey)
	if _, ok := keyCache.Get(keyHash); ok {
		t.Fatalf("cache should not have key before first ingest")
	}

	// Ingest with CF-IPCountry header
	rec := doJSONHeaders(t, r, http.MethodPost, "/a/e", map[string]string{
		"sid":  siteID,
		"path": "/docs",
		"ref":  "https://news.ycombinator.com/item?id=123",
	}, map[string]string{
		"X-Write-Key":  writeKey,
		"CF-IPCountry": "es",
	})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("ingest = %d, want 204", rec.Code)
	}

	// Verify key was cached
	if cachedID, ok := keyCache.Get(keyHash); !ok || cachedID != siteID {
		t.Fatalf("cached key = %q, %v; want %q, true", cachedID, ok, siteID)
	}

	// Second ingest (should hit keyCache)
	rec2 := doJSONHeaders(t, r, http.MethodPost, "/a/e", map[string]string{
		"sid":  siteID,
		"path": "/docs",
		"ref":  "https://news.ycombinator.com/item?id=123",
	}, map[string]string{
		"X-Write-Key":  writeKey,
		"CF-IPCountry": "es",
	})
	if rec2.Code != http.StatusNoContent {
		t.Fatalf("ingest 2 = %d, want 204", rec2.Code)
	}

	// Flush buffer
	flusher.Flush()

	// Verify views in database
	st, err := database.Stats(db, siteID, 7, time.Now())
	if err != nil {
		t.Fatalf("stats: %v", err)
	}
	if st.Total != 2 {
		t.Fatalf("st.Total = %d, want 2", st.Total)
	}
	if len(st.TopCountries) != 1 || st.TopCountries[0].Label != "ES" || st.TopCountries[0].Views != 2 {
		t.Fatalf("unexpected TopCountries: %+v", st.TopCountries)
	}

	// Test site deletion evicts key from cache
	delReq := httptest.NewRequest(http.MethodDelete, "/s/"+siteID, nil)
	delRec := httptest.NewRecorder()
	r.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("delete site = %d, want 204", delRec.Code)
	}

	if _, ok := keyCache.Get(keyHash); ok {
		t.Fatalf("key should be evicted from keyCache after site deletion")
	}
}

func TestBatchFlusherCapacityTrigger(t *testing.T) {
	cfg := config.Load()
	cfg.DBPath = filepath.Join(t.TempDir(), "test.db")
	db, err := database.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	s, _, err := database.CreateSite(db, "capacity.example.com", "user@example.com", "pepper")
	if err != nil {
		t.Fatalf("create site: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// High flushInterval (1 hour) but small maxItems (2 cells)
	flusher := services.NewBatchFlusher(ctx, db, time.Hour, 2)
	defer flusher.Close()

	day := "2026-09-11"
	flusher.Record(s.ID, day, "/p1", "ref1", "ES")
	flusher.Record(s.ID, day, "/p2", "ref2", "FR") // hits capacity (2 items), triggers flushCh

	// Give the background worker goroutine a brief moment to process the flushCh signal
	time.Sleep(100 * time.Millisecond)

	stats, err := database.Stats(db, s.ID, 7, time.Date(2026, 9, 11, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("stats: %v", err)
	}

	if stats.Total != 2 {
		t.Fatalf("stats.Total = %d, want 2 from capacity flush", stats.Total)
	}
}

func TestBatchFlusherEvictSite(t *testing.T) {
	cfg := config.Load()
	cfg.DBPath = filepath.Join(t.TempDir(), "test.db")
	db, err := database.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	s1, _, err := database.CreateSite(db, "s1.example.com", "u", "pepper")
	if err != nil {
		t.Fatalf("create site 1: %v", err)
	}
	s2, _, err := database.CreateSite(db, "s2.example.com", "u", "pepper")
	if err != nil {
		t.Fatalf("create site 2: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	flusher := services.NewBatchFlusher(ctx, db, time.Hour, 1000)
	defer flusher.Close()

	day := "2026-09-14"
	_ = flusher.Record(s1.ID, day, "/home", "ref1", "ES")
	_ = flusher.Record(s1.ID, day, "/about", "ref2", "FR")
	_ = flusher.Record(s2.ID, day, "/index", "ref3", "DE")

	// Evict s1
	flusher.EvictSite(s1.ID)

	// Flush to database
	flusher.Flush()

	// Verify s1 has 0 stats in DB
	st1, err := database.Stats(db, s1.ID, 7, time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("stats s1: %v", err)
	}
	if st1.Total != 0 {
		t.Fatalf("s1.Total = %d, want 0 after eviction", st1.Total)
	}

	// Verify s2 has 1 stat in DB
	st2, err := database.Stats(db, s2.ID, 7, time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("stats s2: %v", err)
	}
	if st2.Total != 1 {
		t.Fatalf("s2.Total = %d, want 1", st2.Total)
	}

	// Nil receiver and empty ID safety
	var nilFlusher *services.BatchFlusher
	nilFlusher.EvictSite("s1")
	flusher.EvictSite("")
}

func TestBatchFlusherDeletedSiteIsolation(t *testing.T) {
	cfg := config.Load()
	cfg.DBPath = filepath.Join(t.TempDir(), "test.db")
	db, err := database.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	sA, _, err := database.CreateSite(db, "site-a.example.com", "u", "pepper")
	if err != nil {
		t.Fatalf("create site A: %v", err)
	}
	sB, _, err := database.CreateSite(db, "site-b.example.com", "u", "pepper")
	if err != nil {
		t.Fatalf("create site B: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	flusher := services.NewBatchFlusher(ctx, db, time.Hour, 1000)
	defer flusher.Close()

	day := "2026-09-14"
	// Record 5 views for site A
	_ = flusher.Record(sA.ID, day, "/page1", "", "ES")
	_ = flusher.Record(sA.ID, day, "/page2", "", "FR")
	_ = flusher.Record(sA.ID, day, "/page3", "", "DE")
	_ = flusher.Record(sA.ID, day, "/page1", "", "ES")
	_ = flusher.Record(sA.ID, day, "/page2", "", "FR")

	// Record 3 views for site B
	_ = flusher.Record(sB.ID, day, "/dead1", "", "US")
	_ = flusher.Record(sB.ID, day, "/dead2", "", "GB")
	_ = flusher.Record(sB.ID, day, "/dead1", "", "US")

	// Delete site B directly from SQLite while views are buffered in memory
	if err := database.DeleteSite(db, sB.ID); err != nil {
		t.Fatalf("delete site B: %v", err)
	}

	// Flush buffer: must isolate site B's foreign key error, discard dead site views,
	// commit site A's views, and NOT loop or re-merge site B into memory.
	flusher.Flush()

	stA, err := database.Stats(db, sA.ID, 7, time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("stats site A: %v", err)
	}
	if stA.Total != 5 {
		t.Fatalf("stA.Total = %d, want 5", stA.Total)
	}

	// Calling Flush() a second time should be clean and not re-attempt anything
	flusher.Flush()

	stA2, err := database.Stats(db, sA.ID, 7, time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("stats site A after second flush: %v", err)
	}
	if stA2.Total != 5 {
		t.Fatalf("stA2.Total = %d, want 5", stA2.Total)
	}
}

func TestBatchFlusherShutdownDrain(t *testing.T) {
	t.Run("DrainGuaranteedOnClose", func(t *testing.T) {
		cfg := config.Load()
		cfg.DBPath = filepath.Join(t.TempDir(), "test.db")
		db, err := database.Open(cfg.DBPath)
		if err != nil {
			t.Fatalf("open db: %v", err)
		}
		defer db.Close()

		s, _, err := database.CreateSite(db, "drain.example.com", "user@example.com", "pepper")
		if err != nil {
			t.Fatalf("create site: %v", err)
		}

		ctx := context.Background()
		flusher := services.NewBatchFlusher(ctx, db, time.Hour, 1000)

		day := "2026-09-14"
		_ = flusher.Record(s.ID, day, "/p1", "", "US")
		_ = flusher.Record(s.ID, day, "/p2", "", "GB")
		_ = flusher.Record(s.ID, day, "/p3", "", "DE")

		// Immediately close without sleep
		flusher.Close()

		stats, err := database.Stats(db, s.ID, 7, time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC))
		if err != nil {
			t.Fatalf("stats: %v", err)
		}
		if stats.Total != 3 {
			t.Fatalf("stats.Total = %d, want 3 after Close() drain", stats.Total)
		}
	})

	t.Run("RecordAfterCloseFallback", func(t *testing.T) {
		cfg := config.Load()
		cfg.DBPath = filepath.Join(t.TempDir(), "test.db")
		db, err := database.Open(cfg.DBPath)
		if err != nil {
			t.Fatalf("open db: %v", err)
		}
		defer db.Close()

		s, _, err := database.CreateSite(db, "closed.example.com", "user@example.com", "pepper")
		if err != nil {
			t.Fatalf("create site: %v", err)
		}

		flusher := services.NewBatchFlusher(context.Background(), db, time.Hour, 1000)
		flusher.Close()

		day := "2026-09-14"
		if err := flusher.Record(s.ID, day, "/late", "", "CA"); err != nil {
			t.Fatalf("Record after close failed: %v", err)
		}

		stats, err := database.Stats(db, s.ID, 7, time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC))
		if err != nil {
			t.Fatalf("stats: %v", err)
		}
		if stats.Total != 1 {
			t.Fatalf("stats.Total = %d, want 1 from direct write fallback", stats.Total)
		}
	})

	t.Run("ConcurrentRecordDuringClose", func(t *testing.T) {
		cfg := config.Load()
		cfg.DBPath = filepath.Join(t.TempDir(), "test.db")
		db, err := database.Open(cfg.DBPath)
		if err != nil {
			t.Fatalf("open db: %v", err)
		}
		defer db.Close()

		s, _, err := database.CreateSite(db, "concurrent.example.com", "user@example.com", "pepper")
		if err != nil {
			t.Fatalf("create site: %v", err)
		}

		flusher := services.NewBatchFlusher(context.Background(), db, 100*time.Millisecond, 50)
		day := "2026-09-14"

		const goroutines = 10
		const itemsPerGoroutine = 50
		const expectedTotal = goroutines * itemsPerGoroutine

		var wg sync.WaitGroup
		wg.Add(goroutines)

		for i := 0; i < goroutines; i++ {
			go func(id int) {
				defer wg.Done()
				path := fmt.Sprintf("/page-%d", id)
				for j := 0; j < itemsPerGoroutine; j++ {
					_ = flusher.Record(s.ID, day, path, "", "US")
					time.Sleep(50 * time.Microsecond)
				}
			}(i)
		}

		// Concurrently close during recording
		time.Sleep(2 * time.Millisecond)
		flusher.Close()

		wg.Wait()

		stats, err := database.Stats(db, s.ID, 7, time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC))
		if err != nil {
			t.Fatalf("stats: %v", err)
		}
		if stats.Total != expectedTotal {
			t.Fatalf("stats.Total = %d, want %d (dropped %d views during concurrent close)",
				stats.Total, expectedTotal, expectedTotal-stats.Total)
		}
	})
}

func TestSitesDeleteEvictsFlusher(t *testing.T) {
	cfg := config.Load()
	cfg.DevMode = true
	cfg.SiteKeyPepper = "test-pepper"
	cfg.CountryHeader = "CF-IPCountry"
	cfg.DBPath = filepath.Join(t.TempDir(), "test.db")
	db, err := database.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	flusher := services.NewBatchFlusher(ctx, db, time.Hour, 1000)
	defer flusher.Close()
	keyCache := services.NewKeyCache(100)

	r := handlers.NewRouter(cfg, db, auth.NewAuthService(cfg, db), flusher, keyCache)

	siteID1, key1 := createSite(t, r, "evict1.example.com")
	siteID2, key2 := createSite(t, r, "evict2.example.com")

	// Post views to both sites in buffer
	postView(t, r, siteID1, key1, "/p1", "ref", true)
	postView(t, r, siteID2, key2, "/p2", "ref", true)

	// Delete site 1 while views are still in buffer
	delReq := httptest.NewRequest(http.MethodDelete, "/s/"+siteID1, nil)
	delRec := httptest.NewRecorder()
	r.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("delete site = %d, want 204", delRec.Code)
	}

	// Flush buffer
	flusher.Flush()

	// Verify site 2 views persisted cleanly. The views came in through the HTTP
	// ingest path, which stamps them with today's date, so the stats window has to
	// end today too: a fixed date only holds for the week after it was written.
	st2, err := database.Stats(db, siteID2, 7, time.Now().UTC())
	if err != nil {
		t.Fatalf("stats site 2: %v", err)
	}
	if st2.Total != 1 {
		t.Fatalf("st2.Total = %d, want 1", st2.Total)
	}
}

func TestIsForeignKeyError(t *testing.T) {
	if database.IsForeignKeyError(nil) {
		t.Errorf("IsForeignKeyError(nil) = true, want false")
	}
	if database.IsForeignKeyError(errors.New("sqlite: database is locked")) {
		t.Errorf("IsForeignKeyError(locked) = true, want false")
	}
	if !database.IsForeignKeyError(errors.New("FOREIGN KEY constraint failed")) {
		t.Errorf("IsForeignKeyError(FOREIGN KEY constraint failed) = false, want true")
	}
	if !database.IsForeignKeyError(fmt.Errorf("wrapped error: %w", errors.New("foreign key constraint failed"))) {
		t.Errorf("IsForeignKeyError(wrapped lowercase) = false, want true")
	}
}

func TestBatchFlusherHardMemoryCap(t *testing.T) {
	cfg := config.Load()
	cfg.DevMode = true
	cfg.SiteKeyPepper = "test-pepper"
	cfg.DBPath = filepath.Join(t.TempDir(), "cap_test.db")
	db, err := database.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Hard cap of 2 distinct cells, long interval.
	flusher := services.NewBatchFlusherWithCap(ctx, db, time.Hour, 2, 2)
	keyCache := services.NewKeyCache(100)
	r := handlers.NewRouter(cfg, db, auth.NewAuthService(cfg, db), flusher, keyCache)

	siteID, key := createSite(t, r, "cap.example.com")
	// Warm the key cache before stalling SQLite writes.
	keyCache.Set(database.KeyHash(cfg.SiteKeyPepper, key), siteID)

	// Hold SQLite's write lock and park one Flush() on it so bf.flushMu stays held
	// while we deterministically fill the in-memory buffer to its hard cap.
	tx, err := db.BeginImmediate()
	if err != nil {
		t.Fatalf("begin immediate: %v", err)
	}
	defer func() {
		_ = tx.Rollback()
		flusher.Close()
	}()

	if err := flusher.Record(siteID, "2026-09-14", "/inflight", "", ""); err != nil {
		t.Fatalf("record /inflight: %v", err)
	}
	flushDone := make(chan struct{})
	go func() {
		flusher.Flush()
		close(flushDone)
	}()
	time.Sleep(25 * time.Millisecond)

	if err := flusher.Record(siteID, "2026-09-14", "/a", "", ""); err != nil {
		t.Fatalf("record /a: %v", err)
	}
	if err := flusher.Record(siteID, "2026-09-14", "/b", "", ""); err != nil {
		t.Fatalf("record /b: %v", err)
	}
	// Existing cell still increments even at cap.
	if err := flusher.Record(siteID, "2026-09-14", "/a", "", ""); err != nil {
		t.Fatalf("increment existing /a at cap: %v", err)
	}
	// New distinct cell hits hard cap.
	if err := flusher.Record(siteID, "2026-09-14", "/c", "", ""); !errors.Is(err, services.ErrBufferFull) {
		t.Fatalf("record new /c at cap = %v, want ErrBufferFull", err)
	}

	// HTTP ingest returns 503 when buffer is full.
	rec := postView(t, r, siteID, key, "/overflow", "", true)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("ingest at hard buffer cap = %d, want 503: %s", rec.Code, rec.Body.String())
	}

	_ = tx.Rollback()
	<-flushDone
}

func TestBatchFlusherPerSiteCellCap(t *testing.T) {
	cfg := config.Load()
	cfg.DevMode = true
	cfg.SiteKeyPepper = "test-pepper"
	cfg.DBPath = filepath.Join(t.TempDir(), "persite_cap.db")
	db, err := database.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Global cap 100, per-site cap 2.
	flusher := services.NewBatchFlusherWithLimits(ctx, db, time.Hour, 100, 100, 2)
	keyCache := services.NewKeyCache(100)
	r := handlers.NewRouter(cfg, db, auth.NewAuthService(cfg, db), flusher, keyCache)

	siteA, keyA := createSite(t, r, "tenant-a.example.com")
	siteB, keyB := createSite(t, r, "tenant-b.example.com")
	keyCache.Set(database.KeyHash(cfg.SiteKeyPepper, keyA), siteA)
	keyCache.Set(database.KeyHash(cfg.SiteKeyPepper, keyB), siteB)

	tx, err := db.BeginImmediate()
	if err != nil {
		t.Fatalf("begin immediate: %v", err)
	}
	defer func() {
		_ = tx.Rollback()
		flusher.Close()
	}()

	_ = flusher.Record(siteB, "2026-09-14", "/warmup", "", "")
	flushDone := make(chan struct{})
	go func() {
		flusher.Flush()
		close(flushDone)
	}()
	time.Sleep(25 * time.Millisecond)

	// Site A hits its per-site cap of 2 distinct cells.
	if err := flusher.Record(siteA, "2026-09-14", "/a1", "", ""); err != nil {
		t.Fatalf("siteA /a1: %v", err)
	}
	if err := flusher.Record(siteA, "2026-09-14", "/a2", "", ""); err != nil {
		t.Fatalf("siteA /a2: %v", err)
	}
	if rec := postView(t, r, siteA, keyA, "/a3", "", true); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("siteA over per-site cap = %d, want 503", rec.Code)
	}

	// Site B MUST still be able to record views without being blocked by Site A.
	if rec := postView(t, r, siteB, keyB, "/b1", "", true); rec.Code != http.StatusNoContent {
		t.Fatalf("siteB should not be affected by siteA cap: got %d", rec.Code)
	}

	_ = tx.Rollback()
	<-flushDone
}

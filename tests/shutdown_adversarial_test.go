package tests

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ulzuhan/analyticsdrop/internal/config"
	"github.com/Ulzuhan/analyticsdrop/internal/database"
	"github.com/Ulzuhan/analyticsdrop/internal/services"
)

// TestAdversarialRapidStartStopCycles verifies that rapid creation, recording,
// and closing of BatchFlusher instances does not leak goroutines, deadlock,
// or corrupt metrics.
func TestAdversarialRapidStartStopCycles(t *testing.T) {
	cfg := config.Load()
	cfg.DBPath = filepath.Join(t.TempDir(), "rapid_start_stop.db")
	db, err := database.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	site, _, err := database.CreateSite(db, "rapid.example.com", "user@example.com", "pepper")
	if err != nil {
		t.Fatalf("create site: %v", err)
	}

	day := "2026-09-14"
	const cycles = 100
	const recordsPerCycle = 10
	expectedTotal := 0

	// Track baseline goroutine count
	runtime.GC()
	baselineGoroutines := runtime.NumGoroutine()

	for i := 0; i < cycles; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		flusher := services.NewBatchFlusher(ctx, db, 10*time.Millisecond, 50)

		for j := 0; j < recordsPerCycle; j++ {
			path := fmt.Sprintf("/page-%d", j%3)
			if err := flusher.Record(site.ID, day, path, "direct", "US"); err != nil {
				t.Fatalf("cycle %d record %d failed: %v", i, j, err)
			}
			expectedTotal++
		}

		// Half the time cancel context first, half the time call Close() directly
		if i%2 == 0 {
			cancel()
		}
		flusher.Close()
		cancel()
	}

	// Verify all records were drained to database
	stats, err := database.Stats(db, site.ID, 7, time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("stats: %v", err)
	}

	if stats.Total != expectedTotal {
		t.Fatalf("Total views = %d, want %d (lost %d views across rapid cycles)",
			stats.Total, expectedTotal, expectedTotal-stats.Total)
	}

	// Check that goroutines did not leak significantly
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	currentGoroutines := runtime.NumGoroutine()
	if currentGoroutines > baselineGoroutines+5 {
		t.Errorf("Potential goroutine leak: baseline %d, current %d", baselineGoroutines, currentGoroutines)
	}
}

// TestAdversarialConcurrentRecordDuringCloseThousands stress tests recording
// thousands of cells across multiple goroutines while Close() is triggered concurrently.
// It verifies that zero metrics are lost or corrupted and passes cleanly under -race.
func TestAdversarialConcurrentRecordDuringCloseThousands(t *testing.T) {
	cfg := config.Load()
	cfg.DBPath = filepath.Join(t.TempDir(), "concurrent_close.db")
	db, err := database.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	siteA, _, err := database.CreateSite(db, "site-a.example.com", "user@example.com", "pepper")
	if err != nil {
		t.Fatalf("create site A: %v", err)
	}
	siteB, _, err := database.CreateSite(db, "site-b.example.com", "user@example.com", "pepper")
	if err != nil {
		t.Fatalf("create site B: %v", err)
	}

	day := "2026-09-14"
	flusher := services.NewBatchFlusher(context.Background(), db, 25*time.Millisecond, 100)

	const goroutines = 20
	const recordsPerGoroutine = 250
	const expectedTotal = goroutines * recordsPerGoroutine // 5,000 views total

	var wg sync.WaitGroup
	wg.Add(goroutines)

	var successCount atomic.Int64
	var errCount atomic.Int64

	startSignal := make(chan struct{})

	for i := 0; i < goroutines; i++ {
		go func(gID int) {
			defer wg.Done()
			<-startSignal

			siteID := siteA.ID
			if gID%2 == 1 {
				siteID = siteB.ID
			}

			for j := 0; j < recordsPerGoroutine; j++ {
				path := fmt.Sprintf("/endpoint-%d", j%10)
				country := "US"
				if j%2 == 1 {
					country = "DE"
				}

				if err := flusher.Record(siteID, day, path, "ref", country); err != nil {
					errCount.Add(1)
				} else {
					successCount.Add(1)
				}
				// Micro-yield to interleave executions
				if j%25 == 0 {
					runtime.Gosched()
				}
			}
		}(i)
	}

	// Release all workers simultaneously
	close(startSignal)

	// Interleave Close() while workers are actively recording
	time.Sleep(10 * time.Millisecond)
	flusher.Close()

	wg.Wait()

	if errCount.Load() > 0 {
		t.Fatalf("Encountered %d errors during concurrent record + close", errCount.Load())
	}

	if successCount.Load() != expectedTotal {
		t.Fatalf("Successful records = %d, want %d", successCount.Load(), expectedTotal)
	}

	// Query database for both sites
	statsA, err := database.Stats(db, siteA.ID, 7, time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("stats A: %v", err)
	}
	statsB, err := database.Stats(db, siteB.ID, 7, time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("stats B: %v", err)
	}

	actualTotal := statsA.Total + statsB.Total
	if actualTotal != expectedTotal {
		t.Fatalf("Total persisted views = %d, want %d (lost %d views under concurrent close)",
			actualTotal, expectedTotal, expectedTotal-actualTotal)
	}

	// Ensure each site got exactly half
	halfExpected := expectedTotal / 2
	if statsA.Total != halfExpected || statsB.Total != halfExpected {
		t.Fatalf("Site distribution mismatch: siteA=%d, siteB=%d, want %d each",
			statsA.Total, statsB.Total, halfExpected)
	}
}

// TestAdversarialPostCloseFallbackThousands validates that once Close() has returned,
// recording thousands of cells falls back cleanly to direct synchronous SQLite writes
// with zero dropped views, zero lock contention failures, and correct aggregate totals.
func TestAdversarialPostCloseFallbackThousands(t *testing.T) {
	cfg := config.Load()
	cfg.DBPath = filepath.Join(t.TempDir(), "post_close_fallback.db")
	db, err := database.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	site, _, err := database.CreateSite(db, "postclose.example.com", "user@example.com", "pepper")
	if err != nil {
		t.Fatalf("create site: %v", err)
	}

	day := "2026-09-14"
	flusher := services.NewBatchFlusher(context.Background(), db, time.Hour, 1000)

	// Close immediately before any records
	flusher.Close()

	const goroutines = 25
	const recordsPerGoroutine = 200
	const expectedTotal = goroutines * recordsPerGoroutine // 5,000 views total

	var wg sync.WaitGroup
	wg.Add(goroutines)

	var successCount atomic.Int64
	var errCount atomic.Int64

	for i := 0; i < goroutines; i++ {
		go func(gID int) {
			defer wg.Done()
			path := fmt.Sprintf("/post-close-%d", gID%5)
			for j := 0; j < recordsPerGoroutine; j++ {
				if err := flusher.Record(site.ID, day, path, "direct", "FR"); err != nil {
					errCount.Add(1)
				} else {
					successCount.Add(1)
				}
			}
		}(i)
	}

	wg.Wait()

	if errCount.Load() > 0 {
		t.Fatalf("Record after Close returned %d errors", errCount.Load())
	}

	if successCount.Load() != expectedTotal {
		t.Fatalf("Recorded %d, want %d", successCount.Load(), expectedTotal)
	}

	stats, err := database.Stats(db, site.ID, 7, time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("stats: %v", err)
	}

	if stats.Total != expectedTotal {
		t.Fatalf("Database stats total = %d, want %d (lost %d views in post-close fallback)",
			stats.Total, expectedTotal, expectedTotal-stats.Total)
	}

	// Verify path aggregations
	for _, p := range stats.TopPaths {
		expectedPathViews := expectedTotal / 5
		if p.Views != expectedPathViews {
			t.Errorf("Path %s has %d views, want %d", p.Label, p.Views, expectedPathViews)
		}
	}
}

// TestAdversarialConcurrentMultiClose validates that multiple concurrent calls to Close()
// are completely safe, do not deadlock, and drain properly.
func TestAdversarialConcurrentMultiClose(t *testing.T) {
	cfg := config.Load()
	cfg.DBPath = filepath.Join(t.TempDir(), "multi_close.db")
	db, err := database.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	site, _, err := database.CreateSite(db, "multiclose.example.com", "user@example.com", "pepper")
	if err != nil {
		t.Fatalf("create site: %v", err)
	}

	day := "2026-09-14"
	flusher := services.NewBatchFlusher(context.Background(), db, 50*time.Millisecond, 500)

	// Record some cells
	const preRecords = 300
	for i := 0; i < preRecords; i++ {
		_ = flusher.Record(site.ID, day, fmt.Sprintf("/p-%d", i%10), "ref", "ES")
	}

	// Spawn 20 goroutines all calling Close() simultaneously
	const closers = 20
	var wg sync.WaitGroup
	wg.Add(closers)

	for i := 0; i < closers; i++ {
		go func() {
			defer wg.Done()
			flusher.Close()
		}()
	}

	wg.Wait()

	stats, err := database.Stats(db, site.ID, 7, time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("stats: %v", err)
	}

	if stats.Total != preRecords {
		t.Fatalf("Total stats = %d, want %d after multi-close", stats.Total, preRecords)
	}
}

// TestAdversarialShutdownChaos runs a high-stress chaos test with concurrent
// Record, manual Flush, EvictSite, and Close all executing simultaneously.
func TestAdversarialShutdownChaos(t *testing.T) {
	cfg := config.Load()
	cfg.DBPath = filepath.Join(t.TempDir(), "shutdown_chaos.db")
	db, err := database.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	siteA, _, _ := database.CreateSite(db, "chaos-a.example.com", "user@example.com", "pepper")
	siteB, _, _ := database.CreateSite(db, "chaos-b.example.com", "user@example.com", "pepper")

	day := "2026-09-14"
	flusher := services.NewBatchFlusher(context.Background(), db, 20*time.Millisecond, 50)

	var stopSignal atomic.Bool
	var wg sync.WaitGroup
	var siteARecords atomic.Int64

	// 8 worker goroutines recording to siteA
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for !stopSignal.Load() {
				path := fmt.Sprintf("/path-%d", id)
				if err := flusher.Record(siteA.ID, day, path, "chaos", "IT"); err == nil {
					siteARecords.Add(1)
				}
				time.Sleep(100 * time.Microsecond)
			}
		}(i)
	}

	// 4 workers recording to siteB (which will be evicted concurrently)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for !stopSignal.Load() {
				_ = flusher.Record(siteB.ID, day, "/siteb", "chaos", "FR")
				time.Sleep(200 * time.Microsecond)
			}
		}(i)
	}

	// Concurrent flushers
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stopSignal.Load() {
				flusher.Flush()
				time.Sleep(5 * time.Millisecond)
			}
		}()
	}

	// Concurrent evicter targeting siteB and random dummy IDs
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stopSignal.Load() {
			flusher.EvictSite(siteB.ID)
			flusher.EvictSite("dummy-nonexistent-id")
			time.Sleep(15 * time.Millisecond)
		}
	}()

	// Let chaos run for 100ms
	time.Sleep(100 * time.Millisecond)

	// Close flusher in the middle of ongoing chaos
	flusher.Close()

	// Stop record workers
	stopSignal.Store(true)
	wg.Wait()

	// Perform a final flush just to be completely certain
	flusher.Flush()

	// Query site A total
	statsA, err := database.Stats(db, siteA.ID, 7, time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("stats A: %v", err)
	}

	expectedA := int(siteARecords.Load())
	if statsA.Total != expectedA {
		t.Fatalf("Chaos test site A view mismatch: DB has %d, recorded %d (delta: %d)",
			statsA.Total, expectedA, expectedA-statsA.Total)
	}
}

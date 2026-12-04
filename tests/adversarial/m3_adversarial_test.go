package adversarial

import (
	"context"
	"fmt"
	"math/rand"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Challenge 1: High Concurrency Flusher + KeyCache Integration & Deadlock Check
// ---------------------------------------------------------------------------

// TestAdversarial_M3_HighConcurrencyFlusherAndKeyCache simulates a high-throughput
// HTTP ingest pipeline combining AdvKeyCache and EmpiricalBatchFlusher.
// 50 goroutines ingest 50,000 views across 20 sites while concurrent site deletions,
// negative key queries, and capacity flushes occur simultaneously.
func TestAdversarial_M3_HighConcurrencyFlusherAndKeyCache(t *testing.T) {
	const (
		numSurvivingSites = 10
		numEphemeralSites = 10
		numGoroutines     = 50
		viewsPerWorker    = 1000
	)

	storage := NewStorageOracle()
	cache := NewAdvKeyCache(5000)

	// Register surviving sites
	survivingKeys := make(map[string]string) // siteID -> keyHash
	for i := 0; i < numSurvivingSites; i++ {
		sID := fmt.Sprintf("surviving-site-%02d", i)
		kHash := fmt.Sprintf("hash-surviving-%02d", i)
		storage.AddSite(sID)
		cache.Set(kHash, sID)
		survivingKeys[sID] = kHash
	}

	// Register ephemeral sites
	ephemeralKeys := make(map[string]string)
	for i := 0; i < numEphemeralSites; i++ {
		sID := fmt.Sprintf("ephemeral-site-%02d", i)
		kHash := fmt.Sprintf("hash-ephemeral-%02d", i)
		storage.AddSite(sID)
		cache.Set(kHash, sID)
		ephemeralKeys[sID] = kHash
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Short flush interval (20ms) and moderate capacity (50) to induce frequent flushes
	flusher := NewEmpiricalBatchFlusher(ctx, storage, 20*time.Millisecond, 50)
	defer flusher.Close()

	var survivingViewsSent [numSurvivingSites]atomic.Int64
	var wg sync.WaitGroup

	// 1. Worker goroutines sending views
	for w := 0; w < numGoroutines; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(int64(workerID * 7919)))

			for v := 0; v < viewsPerWorker; v++ {
				// 70% surviving site, 20% ephemeral site, 10% bogus key
				roll := rng.Intn(100)
				if roll < 70 {
					siteIdx := rng.Intn(numSurvivingSites)
					sID := fmt.Sprintf("surviving-site-%02d", siteIdx)
					kHash := survivingKeys[sID]

					// Check cache
					cachedID, ok := cache.Get(kHash)
					if !ok || cachedID != sID {
						t.Errorf("expected positive hit for surviving site %s", sID)
						return
					}

					path := fmt.Sprintf("/page-%d", rng.Intn(5))
					if err := flusher.Record(sID, "2026-09-14", path, "example.com", "US"); err != nil {
						t.Errorf("record view failed for %s: %v", sID, err)
						return
					}
					survivingViewsSent[siteIdx].Add(1)
				} else if roll < 90 {
					siteIdx := rng.Intn(numEphemeralSites)
					sID := fmt.Sprintf("ephemeral-site-%02d", siteIdx)
					kHash := ephemeralKeys[sID]

					if cachedID, ok := cache.Get(kHash); ok && cachedID == sID {
						path := fmt.Sprintf("/eph-%d", rng.Intn(5))
						_ = flusher.Record(sID, "2026-09-14", path, "eph.com", "FR")
					}
				} else {
					// Bogus key
					bogusHash := fmt.Sprintf("bogus-%d", rng.Intn(10000))
					cache.SetNegative(bogusHash)
				}
			}
		}(w)
	}

	// 2. Concurrently delete ephemeral sites halfway through
	deleteDone := make(chan struct{})
	go func() {
		defer close(deleteDone)
		time.Sleep(30 * time.Millisecond)
		for i := 0; i < numEphemeralSites; i++ {
			sID := fmt.Sprintf("ephemeral-site-%02d", i)
			storage.DeleteSite(sID)
			cache.EvictSite(sID)
			flusher.EvictSite(sID)
			time.Sleep(5 * time.Millisecond)
		}
	}()

	wg.Wait()
	<-deleteDone

	// Gracefully close flusher to drain all remaining items
	flusher.Close()

	// Verify exact view preservation for surviving sites
	for i := 0; i < numSurvivingSites; i++ {
		sID := fmt.Sprintf("surviving-site-%02d", i)
		expected := int(survivingViewsSent[i].Load())
		actual := storage.SiteViews(sID)
		if actual != expected {
			t.Fatalf("site %s view mismatch: got %d in storage, want %d (lost=%d)",
				sID, actual, expected, expected-actual)
		}
	}
}

// ---------------------------------------------------------------------------
// Challenge 2: Capacity-Triggered Flush Race & Burst Stress
// ---------------------------------------------------------------------------

// TestAdversarial_M3_CapacityTriggeredFlushBurst verifies that rapid concurrent bursts
// reaching and exceeding maxItems trigger immediate background flushes without losing
// views or deadlocking, even when ticker interval is excessively long (1 hour).
func TestAdversarial_M3_CapacityTriggeredFlushBurst(t *testing.T) {
	storage := NewStorageOracle()
	const maxItems = 10
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Long ticker (1 hour) ensures flush can ONLY happen via capacity triggers
	flusher := NewEmpiricalBatchFlusher(ctx, storage, 1*time.Hour, maxItems)
	defer flusher.Close()

	const numSites = 5
	for i := 0; i < numSites; i++ {
		storage.AddSite(fmt.Sprintf("cap-site-%d", i))
	}

	const burstRounds = 5
	const cellsPerBurst = 50 // 5x maxItems per round

	for round := 0; round < burstRounds; round++ {
		var wg sync.WaitGroup
		for c := 0; c < cellsPerBurst; c++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				sID := fmt.Sprintf("cap-site-%d", idx%numSites)
				path := fmt.Sprintf("/round-%d/path-%d", round, idx)
				if err := flusher.Record(sID, "2026-09-14", path, "", ""); err != nil {
					t.Errorf("record error: %v", err)
				}
			}(c)
		}
		wg.Wait()

		// Wait briefly for capacity-triggered flush to complete
		deadline := time.Now().Add(1 * time.Second)
		expectedViewsSoFar := (round + 1) * cellsPerBurst
		for time.Now().Before(deadline) {
			if storage.TotalViews() >= expectedViewsSoFar {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	flusher.Close()

	expectedTotal := burstRounds * cellsPerBurst
	actualTotal := storage.TotalViews()
	if actualTotal != expectedTotal {
		t.Fatalf("capacity burst flush lost views: got %d, want %d", actualTotal, expectedTotal)
	}
}

// ---------------------------------------------------------------------------
// Challenge 3: Periodic Flush Ticker Stress
// ---------------------------------------------------------------------------

// TestAdversarial_M3_PeriodicFlushTickerContinuous verifies that periodic ticker
// flushes reliably commit views under continuous low-concurrency streaming
// without ever reaching maxItems.
func TestAdversarial_M3_PeriodicFlushTickerContinuous(t *testing.T) {
	storage := NewStorageOracle()
	storage.AddSite("periodic-site")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 15ms ticker, huge capacity (100,000) so capacity trigger never fires
	flusher := NewEmpiricalBatchFlusher(ctx, storage, 15*time.Millisecond, 100000)
	defer flusher.Close()

	const streamCount = 30
	for i := 0; i < streamCount; i++ {
		if err := flusher.Record("periodic-site", "2026-09-14", fmt.Sprintf("/p-%d", i), "", ""); err != nil {
			t.Fatalf("record error: %v", err)
		}
		// Space out slightly faster than ticker to test multiple periodic flush ticks
		time.Sleep(5 * time.Millisecond)
	}

	// Wait up to 500ms for final ticker flush
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if storage.SiteViews("periodic-site") == streamCount {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	if storage.SiteViews("periodic-site") != streamCount {
		t.Fatalf("periodic flush ticker failed to flush all items: got %d, want %d",
			storage.SiteViews("periodic-site"), streamCount)
	}
}

// ---------------------------------------------------------------------------
// Challenge 4: Shutdown Drain & Concurrent Ingestion Race
// ---------------------------------------------------------------------------

// TestAdversarial_M3_ShutdownDrainAndConcurrentIngestRace stress-tests flusher.Close()
// while 40 goroutines are continuously calling flusher.Record().
// Invariant: ZERO views dropped. Every Record() that returns nil must be committed
// either via the shutdown batch flush or the direct-write fallback.
func TestAdversarial_M3_ShutdownDrainAndConcurrentIngestRace(t *testing.T) {
	storage := NewStorageOracle()
	storage.AddSite("shutdown-site")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	flusher := NewEmpiricalBatchFlusher(ctx, storage, 50*time.Millisecond, 500)

	const numWorkers = 40
	const viewsPerWorker = 200
	var successCount atomic.Int64
	var wg sync.WaitGroup

	// Start workers
	for w := 0; w < numWorkers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i := 0; i < viewsPerWorker; i++ {
				path := fmt.Sprintf("/worker-%d/p-%d", workerID, i)
				err := flusher.Record("shutdown-site", "2026-09-14", path, "", "")
				if err == nil {
					successCount.Add(1)
				}
				if i%20 == 0 {
					time.Sleep(1 * time.Millisecond)
				}
			}
		}(w)
	}

	// Sleep slightly, then close concurrently while workers are mid-flight
	time.Sleep(5 * time.Millisecond)
	flusher.Close()

	wg.Wait()

	// Direct writes and batch writes combined must equal total successful Record() calls
	expected := int(successCount.Load())
	actual := storage.SiteViews("shutdown-site")
	if actual != expected {
		t.Fatalf("shutdown race dropped views: recorded=%d, committed=%d (lost=%d)",
			expected, actual, expected-actual)
	}
}

// ---------------------------------------------------------------------------
// Challenge 5: Post-Shutdown Fallback Scalability
// ---------------------------------------------------------------------------

// TestAdversarial_M3_PostShutdownDirectWriteFallback verifies that after flusher.Close()
// has completed, subsequent calls to Record() seamlessly fall back to synchronous direct writes.
func TestAdversarial_M3_PostShutdownDirectWriteFallback(t *testing.T) {
	storage := NewStorageOracle()
	storage.AddSite("fallback-site")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	flusher := NewEmpiricalBatchFlusher(ctx, storage, 1*time.Second, 500)
	flusher.Close() // closed immediately

	const numWrites = 500
	var wg sync.WaitGroup
	var successCount atomic.Int64

	for i := 0; i < numWrites; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			err := flusher.Record("fallback-site", "2026-09-14", fmt.Sprintf("/fb-%d", idx), "", "")
			if err == nil {
				successCount.Add(1)
			}
		}(i)
	}

	wg.Wait()

	if int(successCount.Load()) != numWrites {
		t.Fatalf("expected all %d post-close direct writes to succeed, got %d", numWrites, successCount.Load())
	}

	if storage.SiteViews("fallback-site") != numWrites {
		t.Fatalf("storage views mismatch: got %d, want %d", storage.SiteViews("fallback-site"), numWrites)
	}

	if storage.directWrites.Load() != numWrites {
		t.Fatalf("expected %d direct writes on closed flusher, got %d", numWrites, storage.directWrites.Load())
	}
}

// ---------------------------------------------------------------------------
// Challenge 6: Goroutine Leak Verification Across Flusher Lifecycles
// ---------------------------------------------------------------------------

// TestAdversarial_M3_GoroutineLeakVerification verifies that creating and closing
// multiple BatchFlusher instances cleanly terminates all background goroutines
// (ticker goroutine, run loop goroutine) without leaking goroutines.
func TestAdversarial_M3_GoroutineLeakVerification(t *testing.T) {
	storage := NewStorageOracle()
	storage.AddSite("leak-test-site")

	// Allow existing background routines to settle
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	const cycles = 50
	for i := 0; i < cycles; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		bf := NewEmpiricalBatchFlusher(ctx, storage, 10*time.Millisecond, 10)
		_ = bf.Record("leak-test-site", "2026-09-14", "/p", "", "")
		cancel()
		bf.Close()
	}

	// Allow terminated goroutines to clean up
	runtime.GC()
	deadline := time.Now().Add(1 * time.Second)
	var finalGoroutines int
	for time.Now().Before(deadline) {
		runtime.Gosched()
		finalGoroutines = runtime.NumGoroutine()
		// Allow small variance (e.g. test runner routines)
		if finalGoroutines <= baseGoroutines+2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	if finalGoroutines > baseGoroutines+2 {
		t.Fatalf("goroutine leak detected after %d flusher cycles: base=%d, final=%d (leaked=%d)",
			cycles, baseGoroutines, finalGoroutines, finalGoroutines-baseGoroutines)
	}
}

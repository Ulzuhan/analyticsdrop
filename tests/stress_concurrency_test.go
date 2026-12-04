package tests

import (
	"context"
	"fmt"
	"io"
	"log"
	"math/rand"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ulzuhan/analyticsdrop/internal/config"
	"github.com/Ulzuhan/analyticsdrop/internal/database"
	"github.com/Ulzuhan/analyticsdrop/internal/services"
)

// TestStressFlusherConcurrentDeletions_SurvivingViewsPreserved stresses BatchFlusher
// under high-concurrency ingestion and continuous random site creations/deletions.
// It verifies:
// 1. Surviving sites never lose any recorded views.
// 2. Zero data races occur under -race.
// 3. No deadlock or permanent retry loop occurs.
func TestStressFlusherConcurrentDeletions_SurvivingViewsPreserved(t *testing.T) {
	log.SetOutput(io.Discard)
	defer log.SetOutput(log.Writer())
	cfg := config.Load()
	cfg.DBPath = filepath.Join(t.TempDir(), "stress_surviving.db")
	db, err := database.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// High-frequency flusher: 10ms interval, small capacity 25 to force frequent flushCh triggers
	flusher := services.NewBatchFlusher(ctx, db, 10*time.Millisecond, 25)

	// 1. Create 5 persistent surviving sites
	const numSurviving = 5
	survivingSites := make([]*database.Site, numSurviving)
	for i := 0; i < numSurviving; i++ {
		s, _, err := database.CreateSite(db, fmt.Sprintf("survive-%d.example.com", i), "user@example.com", "pepper")
		if err != nil {
			t.Fatalf("create surviving site %d: %v", i, err)
		}
		survivingSites[i] = s
	}

	// Oracle: track exact number of views recorded for each surviving site
	survivingCounts := make([]int64, numSurviving)

	// Mutex-protected slice of active ephemeral sites that will be deleted randomly
	var ephemMu sync.Mutex
	ephemSites := make([]string, 0, 100)

	// Pre-seed some ephemeral sites
	for i := 0; i < 10; i++ {
		s, _, err := database.CreateSite(db, fmt.Sprintf("ephem-seed-%d.example.com", i), "user", "pepper")
		if err == nil {
			ephemSites = append(ephemSites, s.ID)
		}
	}

	stopCh := make(chan struct{})
	var wg sync.WaitGroup

	day := "2026-09-14"

	// 2. Deletion/Creation workers (2 goroutines)
	const numDeleters = 2
	for i := 0; i < numDeleters; i++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(time.Now().UnixNano() + int64(workerID*1000)))
			iter := 0
			for {
				select {
				case <-stopCh:
					return
				default:
				}

				iter++
				// Create new ephemeral site
				s, _, err := database.CreateSite(db, fmt.Sprintf("ephem-%d-%d.example.com", workerID, iter), "user", "pepper")
				if err == nil {
					ephemMu.Lock()
					ephemSites = append(ephemSites, s.ID)
					ephemMu.Unlock()
				}

				// Small sleep to control churn rate
				time.Sleep(time.Duration(rng.Intn(10)+5) * time.Millisecond)

				// Randomly pick an ephemeral site to delete
				ephemMu.Lock()
				if len(ephemSites) > 3 {
					idx := rng.Intn(len(ephemSites))
					toDelete := ephemSites[idx]
					ephemSites = append(ephemSites[:idx], ephemSites[idx+1:]...)
					ephemMu.Unlock()

					// Delete from DB and evict from flusher
					_ = database.DeleteSite(db, toDelete)
					flusher.EvictSite(toDelete)
				} else {
					ephemMu.Unlock()
				}
			}
		}(i)
	}

	// 3. Ingestion workers (6 goroutines)
	const numIngest = 6
	for i := 0; i < numIngest; i++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(time.Now().UnixNano() + int64(workerID*500)))

			for {
				select {
				case <-stopCh:
					return
				default:
				}

				isSurviving := rng.Float32() < 0.6
				if isSurviving {
					targetIdx := rng.Intn(numSurviving)
					targetSite := survivingSites[targetIdx]
					path := fmt.Sprintf("/page-%d", rng.Intn(5))
					country := "ES"
					if rng.Float32() < 0.5 {
						country = "US"
					}

					atomic.AddInt64(&survivingCounts[targetIdx], 1)
					_ = flusher.Record(targetSite.ID, day, path, "direct", country)
				} else {
					var targetID string
					ephemMu.Lock()
					if len(ephemSites) > 0 {
						targetID = ephemSites[rng.Intn(len(ephemSites))]
					}
					ephemMu.Unlock()

					if targetID != "" {
						_ = flusher.Record(targetID, day, "/ephem", "", "FR")
					}
				}

				time.Sleep(time.Duration(rng.Intn(1000)+200) * time.Microsecond)
			}
		}(i)
	}

	// Run stress period for 1 second
	time.Sleep(1000 * time.Millisecond)

	// Stop workers
	close(stopCh)
	wg.Wait()

	// Drain flusher completely
	flusher.Close()

	// 4. Verify that surviving sites have 100% of their views preserved!
	for i, site := range survivingSites {
		expected := atomic.LoadInt64(&survivingCounts[i])
		stats, err := database.Stats(db, site.ID, 7, time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC))
		if err != nil {
			t.Fatalf("stats for surviving site %s: %v", site.ID, err)
		}

		if int64(stats.Total) != expected {
			t.Errorf("SURVIVING SITE VIEW LOSS DETECTED: site %s (%s) got %d views in DB, want %d (lost %d views!)",
				site.ID, site.Domain, stats.Total, expected, expected-int64(stats.Total))
		} else {
			t.Logf("Surviving site %s (%s): %d / %d views perfectly preserved",
				site.ID, site.Domain, stats.Total, expected)
		}
	}
}

// TestAdversarial_ConcurrentSiteDeletionDuringBatchFlush targets the specific
// race condition between filterExistingSites and execViewsBatch:
// If multiple sites are deleted in rapid succession while a batch is flushing,
// does RecordViewsBatch return an unhandled foreign key error and cause
// BatchFlusher to drop valid site views?
func TestAdversarial_ConcurrentSiteDeletionDuringBatchFlush(t *testing.T) {
	log.SetOutput(io.Discard)
	defer log.SetOutput(log.Writer())
	cfg := config.Load()
	cfg.DBPath = filepath.Join(t.TempDir(), "adversarial_flush.db")
	db, err := database.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	const iterations = 15
	droppedBatches := 0
	droppedViews := 0

	for iter := 0; iter < iterations; iter++ {
		// Create surviving site and multiple ephemeral sites
		surviveSite, _, err := database.CreateSite(db, fmt.Sprintf("survive-%d.example.com", iter), "u", "p")
		if err != nil {
			t.Fatalf("create survive site: %v", err)
		}

		ephem1, _, _ := database.CreateSite(db, fmt.Sprintf("ephem1-%d.example.com", iter), "u", "p")
		ephem2, _, _ := database.CreateSite(db, fmt.Sprintf("ephem2-%d.example.com", iter), "u", "p")
		ephem3, _, _ := database.CreateSite(db, fmt.Sprintf("ephem3-%d.example.com", iter), "u", "p")

		flusher := services.NewBatchFlusher(context.Background(), db, time.Hour, 10000)

		day := "2026-09-14"
		const surviveViews = 10
		for v := 0; v < surviveViews; v++ {
			_ = flusher.Record(surviveSite.ID, day, fmt.Sprintf("/p-%d", v), "", "US")
		}
		_ = flusher.Record(ephem1.ID, day, "/e1", "", "FR")
		_ = flusher.Record(ephem2.ID, day, "/e2", "", "DE")
		_ = flusher.Record(ephem3.ID, day, "/e3", "", "ES")

		// Concurrently delete ephem sites with tiny staggered delays to race with filterExistingSites
		var delWg sync.WaitGroup
		delWg.Add(3)
		go func() {
			defer delWg.Done()
			_ = database.DeleteSite(db, ephem1.ID)
			flusher.EvictSite(ephem1.ID)
		}()
		go func() {
			defer delWg.Done()
			time.Sleep(time.Duration(rand.Intn(500)) * time.Microsecond)
			_ = database.DeleteSite(db, ephem2.ID)
			flusher.EvictSite(ephem2.ID)
		}()
		go func() {
			defer delWg.Done()
			time.Sleep(time.Duration(rand.Intn(1000)) * time.Microsecond)
			_ = database.DeleteSite(db, ephem3.ID)
			flusher.EvictSite(ephem3.ID)
		}()

		// Concurrently flush
		flusher.Flush()
		delWg.Wait()
		flusher.Close()

		stats, err := database.Stats(db, surviveSite.ID, 7, time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC))
		if err != nil {
			t.Fatalf("stats: %v", err)
		}

		if stats.Total != surviveViews {
			droppedBatches++
			droppedViews += (surviveViews - stats.Total)
			t.Logf("Iteration %d: SURVIVING VIEWS DROPPED! Got %d / %d views", iter, stats.Total, surviveViews)
		}
	}

	if droppedBatches > 0 {
		t.Errorf("ADVERSARIAL CHALLENGE CONFIRMED BUG: In %d / %d iterations, surviving site views were dropped (total %d views lost) due to concurrent site deletions racing with batch flush!",
			droppedBatches, iterations, droppedViews)
	} else {
		t.Logf("Adversarial check: 0 / %d iterations dropped views", iterations)
	}
}

// TestStressFlusherDirectRecordViewsBatch checks RecordViewsBatch resilience
// directly under simulated interleaving.
func TestStressFlusherDirectRecordViewsBatch(t *testing.T) {
	log.SetOutput(io.Discard)
	defer log.SetOutput(log.Writer())
	cfg := config.Load()
	cfg.DBPath = filepath.Join(t.TempDir(), "direct_batch.db")
	db, err := database.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	for iter := 0; iter < 30; iter++ {
		sA, _, _ := database.CreateSite(db, fmt.Sprintf("sa-%d.example.com", iter), "u", "p")
		sB, _, _ := database.CreateSite(db, fmt.Sprintf("sb-%d.example.com", iter), "u", "p")
		sC, _, _ := database.CreateSite(db, fmt.Sprintf("sc-%d.example.com", iter), "u", "p")

		// Delete sB before batch
		_ = database.DeleteSite(db, sB.ID)

		// Goroutine deletes sC concurrently during batch
		go func() {
			time.Sleep(50 * time.Microsecond)
			_ = database.DeleteSite(db, sC.ID)
		}()

		items := []database.AggregatedView{
			{SiteID: sA.ID, Day: "2026-09-14", Path: "/a", Views: 5},
			{SiteID: sB.ID, Day: "2026-09-14", Path: "/b", Views: 3},
			{SiteID: sC.ID, Day: "2026-09-14", Path: "/c", Views: 2},
		}

		err := database.RecordViewsBatch(db, items)
		if err != nil {
			t.Logf("Iteration %d: RecordViewsBatch returned error: %v (IsForeignKeyError: %v)",
				iter, err, database.IsForeignKeyError(err))
		}

		// Check if sA survived
		stA, err := database.Stats(db, sA.ID, 7, time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC))
		if err != nil {
			t.Fatalf("stats sA: %v", err)
		}
		if stA.Total != 5 {
			t.Logf("Iteration %d: sA total = %d, expected 5", iter, stA.Total)
		}
	}
}

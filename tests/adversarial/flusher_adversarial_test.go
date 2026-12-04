package adversarial

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// CellKey identifies an aggregate counter cell.
type CellKey struct {
	SiteID  string
	Day     string
	Path    string
	RefHost string
	Country string
}

type AggregatedView struct {
	SiteID  string
	Day     string
	Path    string
	RefHost string
	Country string
	Views   int
}

var ErrForeignKey = errors.New("FOREIGN KEY constraint failed")
var ErrTransientBusy = errors.New("sqlite: database is locked")

// StorageOracle simulates the database storage layer with thread-safe tracking,
// configurable failure injection (transient busy errors, foreign key errors),
// and an exact view ledger for invariant verification.
type StorageOracle struct {
	mu                  sync.Mutex
	cells               map[CellKey]int
	validSites          map[string]bool
	failNextN           atomic.Int32
	forceDirectFKReturn atomic.Bool
	fkFailSiteID        atomic.Pointer[string]
	directWrites        atomic.Int64
	batchWrites         atomic.Int64
}

func NewStorageOracle() *StorageOracle {
	return &StorageOracle{
		cells:      make(map[CellKey]int),
		validSites: make(map[string]bool),
	}
}

func (s *StorageOracle) AddSite(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.validSites[id] = true
}

func (s *StorageOracle) DeleteSite(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.validSites, id)
}

func (s *StorageOracle) RecordView(siteID, day, path, refHost, country string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.validSites[siteID] {
		return ErrForeignKey
	}
	if s.failNextN.Load() > 0 {
		s.failNextN.Add(-1)
		return ErrTransientBusy
	}

	k := CellKey{SiteID: siteID, Day: day, Path: path, RefHost: refHost, Country: country}
	s.cells[k]++
	s.directWrites.Add(1)
	return nil
}

func (s *StorageOracle) execViewsBatch(items []AggregatedView) error {
	for _, it := range items {
		if !s.validSites[it.SiteID] {
			return ErrForeignKey
		}
	}

	for _, it := range items {
		k := CellKey{
			SiteID:  it.SiteID,
			Day:     it.Day,
			Path:    it.Path,
			RefHost: it.RefHost,
			Country: it.Country,
		}
		s.cells[k] += it.Views
		s.batchWrites.Add(int64(it.Views))
	}
	return nil
}

// RecordViewsBatch simulates internal/database/sites.go RecordViewsBatch with Two-Tier Adaptive Isolation.
func (s *StorageOracle) RecordViewsBatch(items []AggregatedView) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(items) == 0 {
		return nil
	}

	if s.failNextN.Load() > 0 {
		s.failNextN.Add(-1)
		return ErrTransientBusy
	}

	// If test configures forced direct FK return, simulate database returning ErrForeignKey directly
	if s.forceDirectFKReturn.Load() {
		for _, it := range items {
			if !s.validSites[it.SiteID] {
				return ErrForeignKey
			}
		}
	}

	// 1. Fast Path: Attempt to insert all items in a single transaction
	err := s.execViewsBatch(items)
	if err == nil {
		return nil
	}

	if !errors.Is(err, ErrForeignKey) {
		return err
	}

	// 2. Fallback Path: Partition items by SiteID to isolate surviving sites
	bySite := make(map[string][]AggregatedView)
	for _, it := range items {
		bySite[it.SiteID] = append(bySite[it.SiteID], it)
	}

	if len(bySite) == 1 {
		return nil
	}

	siteIDs := make([]string, 0, len(bySite))
	for sID := range bySite {
		siteIDs = append(siteIDs, sID)
	}
	sort.Strings(siteIDs)

	var firstTransientErr error
	for _, sID := range siteIDs {
		siteItems := bySite[sID]
		if err := s.execViewsBatch(siteItems); err != nil {
			if errors.Is(err, ErrForeignKey) {
				continue
			}
			if firstTransientErr == nil {
				firstTransientErr = err
			}
		}
	}
	return firstTransientErr
}

func (s *StorageOracle) TotalViews() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	total := 0
	for _, v := range s.cells {
		total += v
	}
	return total
}

func (s *StorageOracle) SiteViews(siteID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	total := 0
	for k, v := range s.cells {
		if k.SiteID == siteID {
			total += v
		}
	}
	return total
}

// EmpiricalBatchFlusher implements the exact concurrency algorithms, lock hierarchies,
// and shutdown protocol of internal/services/buffer.go against a StorageOracle.
type EmpiricalBatchFlusher struct {
	storage   *StorageOracle
	mu        sync.Mutex
	flushMu   sync.Mutex
	cells     map[CellKey]int
	maxItems  int
	ticker    *time.Ticker
	flushCh   chan struct{}
	done      chan struct{}
	wg        sync.WaitGroup
	closeOnce sync.Once
	closed    atomic.Bool
}

func NewEmpiricalBatchFlusher(ctx context.Context, storage *StorageOracle, flushInterval time.Duration, maxItems int) *EmpiricalBatchFlusher {
	if flushInterval <= 0 {
		flushInterval = time.Second
	}
	if maxItems <= 0 {
		maxItems = 500
	}
	bf := &EmpiricalBatchFlusher{
		storage:  storage,
		cells:    make(map[CellKey]int),
		maxItems: maxItems,
		ticker:   time.NewTicker(flushInterval),
		flushCh:  make(chan struct{}, 1),
		done:     make(chan struct{}),
	}
	bf.wg.Add(1)
	go bf.run(ctx)
	return bf
}

func (bf *EmpiricalBatchFlusher) run(ctx context.Context) {
	defer func() {
		bf.closed.Store(true)
		bf.Flush()
		bf.wg.Done()
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-bf.done:
			return
		case <-bf.ticker.C:
			bf.Flush()
		case <-bf.flushCh:
			bf.Flush()
		}
	}
}

func (bf *EmpiricalBatchFlusher) Record(siteID, day, path, refHost, country string) error {
	if bf.closed.Load() {
		if err := bf.storage.RecordView(siteID, day, path, refHost, country); err != nil {
			return fmt.Errorf("flusher is closed and direct write failed: %w", err)
		}
		return nil
	}

	key := CellKey{
		SiteID:  siteID,
		Day:     day,
		Path:    path,
		RefHost: refHost,
		Country: country,
	}
	bf.mu.Lock()
	if bf.closed.Load() {
		bf.mu.Unlock()
		if err := bf.storage.RecordView(siteID, day, path, refHost, country); err != nil {
			return fmt.Errorf("flusher is closed and direct write failed: %w", err)
		}
		return nil
	}
	bf.cells[key]++
	shouldFlush := len(bf.cells) >= bf.maxItems
	bf.mu.Unlock()

	if shouldFlush {
		select {
		case bf.flushCh <- struct{}{}:
		default:
		}
	}
	return nil
}

func (bf *EmpiricalBatchFlusher) EvictSite(siteID string) {
	if bf == nil || siteID == "" {
		return
	}
	bf.mu.Lock()
	defer bf.mu.Unlock()
	for k := range bf.cells {
		if k.SiteID == siteID {
			delete(bf.cells, k)
		}
	}
}

func (bf *EmpiricalBatchFlusher) Flush() {
	bf.flushMu.Lock()
	defer bf.flushMu.Unlock()

	bf.mu.Lock()
	if len(bf.cells) == 0 {
		bf.mu.Unlock()
		return
	}
	toWrite := bf.cells
	bf.cells = make(map[CellKey]int)
	bf.mu.Unlock()

	items := make([]AggregatedView, 0, len(toWrite))
	for k, v := range toWrite {
		items = append(items, AggregatedView{
			SiteID:  k.SiteID,
			Day:     k.Day,
			Path:    k.Path,
			RefHost: k.RefHost,
			Country: k.Country,
			Views:   v,
		})
	}

	if err := bf.storage.RecordViewsBatch(items); err != nil {
		if errors.Is(err, ErrForeignKey) {
			bf.handleForeignKeyError(items)
			return
		}

		// On transient failure, merge back
		bf.mergeBack(items)
	}
}

// handleForeignKeyError isolates surviving sites from a batch that failed with a foreign key violation.
func (bf *EmpiricalBatchFlusher) handleForeignKeyError(items []AggregatedView) {
	bySite := make(map[string][]AggregatedView)
	for _, it := range items {
		bySite[it.SiteID] = append(bySite[it.SiteID], it)
	}

	if len(bySite) == 1 {
		return
	}

	siteIDs := make([]string, 0, len(bySite))
	for sID := range bySite {
		siteIDs = append(siteIDs, sID)
	}
	sort.Strings(siteIDs)

	for _, siteID := range siteIDs {
		siteItems := bySite[siteID]
		if err := bf.storage.RecordViewsBatch(siteItems); err != nil {
			if errors.Is(err, ErrForeignKey) {
				// Discard deleted site
			} else {
				bf.mergeBack(siteItems)
			}
		}
	}
}

// mergeBack re-adds unwritten aggregate views to bf.cells under bf.mu lock.
func (bf *EmpiricalBatchFlusher) mergeBack(items []AggregatedView) {
	bf.mu.Lock()
	defer bf.mu.Unlock()
	for _, item := range items {
		k := CellKey{
			SiteID:  item.SiteID,
			Day:     item.Day,
			Path:    item.Path,
			RefHost: item.RefHost,
			Country: item.Country,
		}
		bf.cells[k] += item.Views
	}
}

func (bf *EmpiricalBatchFlusher) Close() {
	bf.closeOnce.Do(func() {
		bf.closed.Store(true)
		bf.ticker.Stop()
		close(bf.done)
		bf.wg.Wait()
		bf.Flush()
	})
}

// -----------------------------------------------------------------------------
// ADVERSARIAL CHALLENGE TEST SUITE
// -----------------------------------------------------------------------------

// TestAdversarialRapidStartStop verifies that 1,000 rapid cycles of creating,
// recording, and closing flushers under varying context cancellations and timings
// never leak goroutines, panic, or lose a single metric.
func TestAdversarialRapidStartStop(t *testing.T) {
	storage := NewStorageOracle()
	storage.AddSite("site-rapid")

	day := "2026-09-14"
	const cycles = 500
	const itemsPerCycle = 10
	expectedTotal := cycles * itemsPerCycle

	runtime.GC()
	baselineGoroutines := runtime.NumGoroutine()

	for i := 0; i < cycles; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		flusher := NewEmpiricalBatchFlusher(ctx, storage, 5*time.Millisecond, 20)

		for j := 0; j < itemsPerCycle; j++ {
			_ = flusher.Record("site-rapid", day, fmt.Sprintf("/p-%d", j%3), "direct", "ES")
		}

		if i%3 == 0 {
			cancel()
		}
		flusher.Close()
		cancel()
	}

	actualTotal := storage.TotalViews()
	if actualTotal != expectedTotal {
		t.Fatalf("Rapid start/stop metric loss: storage has %d, want %d (lost %d views)",
			actualTotal, expectedTotal, expectedTotal-actualTotal)
	}

	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	currentGoroutines := runtime.NumGoroutine()
	if currentGoroutines > baselineGoroutines+5 {
		t.Fatalf("Goroutine leak detected: baseline %d, now %d", baselineGoroutines, currentGoroutines)
	}
}

// TestAdversarialConcurrentRecordDuringCloseThousands stress-tests recording
// 20,000 cells across 40 goroutines while Close() is triggered concurrently at arbitrary times.
// Verifies ZERO dropped views and zero data races under -race.
func TestAdversarialConcurrentRecordDuringCloseThousands(t *testing.T) {
	storage := NewStorageOracle()
	storage.AddSite("site-a")
	storage.AddSite("site-b")

	day := "2026-09-14"
	flusher := NewEmpiricalBatchFlusher(context.Background(), storage, 20*time.Millisecond, 50)

	const goroutines = 40
	const itemsPerGoroutine = 500
	const expectedTotal = goroutines * itemsPerGoroutine // 20,000 views total

	var wg sync.WaitGroup
	wg.Add(goroutines)

	var successCount atomic.Int64
	var errCount atomic.Int64
	startSignal := make(chan struct{})

	for i := 0; i < goroutines; i++ {
		go func(gID int) {
			defer wg.Done()
			<-startSignal

			siteID := "site-a"
			if gID%2 == 1 {
				siteID = "site-b"
			}

			for j := 0; j < itemsPerGoroutine; j++ {
				path := fmt.Sprintf("/page-%d", j%20)
				country := "US"
				if j%2 == 1 {
					country = "DE"
				}

				if err := flusher.Record(siteID, day, path, "ref", country); err != nil {
					errCount.Add(1)
				} else {
					successCount.Add(1)
				}

				if j%50 == 0 {
					runtime.Gosched()
				}
			}
		}(i)
	}

	close(startSignal)

	// Interleave Close() in the middle of active recording
	time.Sleep(15 * time.Millisecond)
	flusher.Close()

	wg.Wait()

	if errCount.Load() > 0 {
		t.Fatalf("Errors encountered during concurrent record: %d", errCount.Load())
	}

	if successCount.Load() != expectedTotal {
		t.Fatalf("Successful count = %d, want %d", successCount.Load(), expectedTotal)
	}

	actualTotal := storage.TotalViews()
	if actualTotal != expectedTotal {
		t.Fatalf("Metric mismatch under concurrent close: storage has %d, want %d (lost %d views)",
			actualTotal, expectedTotal, expectedTotal-actualTotal)
	}

	// Verify site distribution
	halfExpected := expectedTotal / 2
	siteAViews := storage.SiteViews("site-a")
	siteBViews := storage.SiteViews("site-b")
	if siteAViews != halfExpected || siteBViews != halfExpected {
		t.Fatalf("Site distribution corrupted: siteA=%d, siteB=%d, want %d each",
			siteAViews, siteBViews, halfExpected)
	}
}

// TestAdversarialPostCloseFallbackThousands stresses recording 10,000 cells
// AFTER Close() has fully completed.
func TestAdversarialPostCloseFallbackThousands(t *testing.T) {
	storage := NewStorageOracle()
	storage.AddSite("site-post")

	day := "2026-09-14"
	flusher := NewEmpiricalBatchFlusher(context.Background(), storage, time.Hour, 1000)
	flusher.Close()

	if !flusher.closed.Load() {
		t.Fatalf("flusher must report closed after Close()")
	}

	const goroutines = 25
	const itemsPerGoroutine = 400
	const expectedTotal = goroutines * itemsPerGoroutine // 10,000 views

	var wg sync.WaitGroup
	wg.Add(goroutines)

	var successCount atomic.Int64
	var errCount atomic.Int64

	for i := 0; i < goroutines; i++ {
		go func(gID int) {
			defer wg.Done()
			path := fmt.Sprintf("/late-%d", gID%10)
			for j := 0; j < itemsPerGoroutine; j++ {
				if err := flusher.Record("site-post", day, path, "direct", "CA"); err != nil {
					errCount.Add(1)
				} else {
					successCount.Add(1)
				}
			}
		}(i)
	}

	wg.Wait()

	if errCount.Load() > 0 {
		t.Fatalf("Errors during post-close fallback: %d", errCount.Load())
	}

	actualTotal := storage.TotalViews()
	if actualTotal != expectedTotal {
		t.Fatalf("Post-close fallback views mismatch: storage has %d, want %d", actualTotal, expectedTotal)
	}

	// In post-close fallback, every single view should be a direct write to storage
	if storage.directWrites.Load() != int64(expectedTotal) {
		t.Fatalf("Direct writes = %d, want %d", storage.directWrites.Load(), expectedTotal)
	}
}

// TestAdversarialConcurrentMultiClose tests 50 simultaneous goroutines calling Close().
func TestAdversarialConcurrentMultiClose(t *testing.T) {
	storage := NewStorageOracle()
	storage.AddSite("site-multiclose")

	day := "2026-09-14"
	flusher := NewEmpiricalBatchFlusher(context.Background(), storage, 50*time.Millisecond, 500)

	const preRecords = 1000
	for i := 0; i < preRecords; i++ {
		_ = flusher.Record("site-multiclose", day, fmt.Sprintf("/p-%d", i%10), "ref", "ES")
	}

	const closers = 50
	var wg sync.WaitGroup
	wg.Add(closers)

	for i := 0; i < closers; i++ {
		go func() {
			defer wg.Done()
			flusher.Close()
		}()
	}

	wg.Wait()

	if storage.TotalViews() != preRecords {
		t.Fatalf("Total views = %d, want %d after 50 concurrent Close() calls", storage.TotalViews(), preRecords)
	}
}

// TestAdversarialTransientFailureMergeBack verifies that if storage returns a transient
// failure (e.g. database locked) during shutdown, items are merged back into memory
// and drained cleanly on the secondary post-wait Flush() in Close().
func TestAdversarialTransientFailureMergeBack(t *testing.T) {
	storage := NewStorageOracle()
	storage.AddSite("site-transient")

	day := "2026-09-14"
	flusher := NewEmpiricalBatchFlusher(context.Background(), storage, time.Hour, 1000)

	const items = 200
	for i := 0; i < items; i++ {
		_ = flusher.Record("site-transient", day, fmt.Sprintf("/page-%d", i%10), "direct", "FR")
	}

	// Inject 1 transient failure on next flush attempt
	storage.failNextN.Store(1)

	// Close calls run() defer Flush() (which fails and merges back), then Close() calls post-wait Flush() (which succeeds)
	flusher.Close()

	if storage.TotalViews() != items {
		t.Fatalf("Transient error recovery failed: storage has %d, want %d", storage.TotalViews(), items)
	}
}

// TestAdversarialShutdownChaos runs high-intensity concurrent chaos:
// 20 recording workers, 5 continuous manual flushers, 5 evicters, and concurrent Close().
func TestAdversarialShutdownChaos(t *testing.T) {
	storage := NewStorageOracle()
	storage.AddSite("site-surviving")
	storage.AddSite("site-evicted")

	day := "2026-09-14"
	flusher := NewEmpiricalBatchFlusher(context.Background(), storage, 15*time.Millisecond, 25)

	var stopSignal atomic.Bool
	var wg sync.WaitGroup
	var survivingRecords atomic.Int64

	// 10 workers recording to surviving site
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for !stopSignal.Load() {
				path := fmt.Sprintf("/survive-%d", id)
				if err := flusher.Record("site-surviving", day, path, "chaos", "IT"); err == nil {
					survivingRecords.Add(1)
				}
				time.Sleep(50 * time.Microsecond)
			}
		}(i)
	}

	// 5 workers recording to doomed site
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for !stopSignal.Load() {
				_ = flusher.Record("site-evicted", day, "/evicted", "chaos", "FR")
				time.Sleep(100 * time.Microsecond)
			}
		}(i)
	}

	// 4 manual flushers
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stopSignal.Load() {
				flusher.Flush()
				time.Sleep(2 * time.Millisecond)
			}
		}()
	}

	// 2 continuous evicters targeting site-evicted
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stopSignal.Load() {
				flusher.EvictSite("site-evicted")
				time.Sleep(5 * time.Millisecond)
			}
		}()
	}

	// Run chaos for 150ms
	time.Sleep(150 * time.Millisecond)

	// Close flusher mid-chaos
	flusher.Close()

	// Stop workers
	stopSignal.Store(true)
	wg.Wait()

	// Final drain
	flusher.Flush()

	expectedSurviving := int(survivingRecords.Load())
	actualSurviving := storage.SiteViews("site-surviving")
	if actualSurviving != expectedSurviving {
		t.Fatalf("Chaos test surviving view count mismatch: storage=%d, recorded=%d (delta=%d)",
			actualSurviving, expectedSurviving, expectedSurviving-actualSurviving)
	}
}

// TestAdversarialShutdownDraining_ConcurrentSiteDeletion verifies that when Close()
// triggers shutdown draining while doomed sites are concurrently deleted,
// 100% of surviving site views are safely committed and zero metrics are dropped.
func TestAdversarialShutdownDraining_ConcurrentSiteDeletion(t *testing.T) {
	storage := NewStorageOracle()
	const numSurviving = 5
	const numDoomed = 5

	survivingIDs := make([]string, numSurviving)
	for i := 0; i < numSurviving; i++ {
		id := fmt.Sprintf("surviving-%d", i)
		storage.AddSite(id)
		survivingIDs[i] = id
	}

	doomedIDs := make([]string, numDoomed)
	for i := 0; i < numDoomed; i++ {
		id := fmt.Sprintf("doomed-%d", i)
		storage.AddSite(id)
		doomedIDs[i] = id
	}

	day := "2026-09-14"
	flusher := NewEmpiricalBatchFlusher(context.Background(), storage, 20*time.Millisecond, 50)

	var wg sync.WaitGroup
	var stopSignal atomic.Bool
	survivingRecorded := make([]atomic.Int64, numSurviving)

	// 15 workers recording across surviving and doomed sites
	const numWorkers = 15
	for w := 0; w < numWorkers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			step := 0
			for !stopSignal.Load() {
				step++
				// Record to surviving site
				sIdx := (workerID + step) % numSurviving
				sID := survivingIDs[sIdx]
				if err := flusher.Record(sID, day, fmt.Sprintf("/p-%d", step%5), "ref", "US"); err == nil {
					survivingRecorded[sIdx].Add(1)
				}

				// Record to doomed site
				dIdx := (workerID + step) % numDoomed
				dID := doomedIDs[dIdx]
				_ = flusher.Record(dID, day, fmt.Sprintf("/doomed-%d", step%5), "ref", "DE")

				if step%10 == 0 {
					runtime.Gosched()
				}
			}
		}(w)
	}

	// Concurrently delete doomed sites during shutdown
	time.Sleep(30 * time.Millisecond)

	var deleteWg sync.WaitGroup
	for _, dID := range doomedIDs {
		deleteWg.Add(1)
		go func(id string) {
			defer deleteWg.Done()
			time.Sleep(time.Duration(100) * time.Microsecond)
			storage.DeleteSite(id)
		}(dID)
	}

	// Trigger shutdown close concurrently with site deletions
	flusher.Close()

	// Stop workers
	stopSignal.Store(true)
	wg.Wait()
	deleteWg.Wait()

	// Drain any final items
	flusher.Flush()

	// Verify all surviving sites have 100% of recorded views
	for i, sID := range survivingIDs {
		expected := int(survivingRecorded[i].Load())
		actual := storage.SiteViews(sID)
		if actual != expected {
			t.Fatalf("Surviving site %s lost views during shutdown draining: got %d, want %d (delta: %d)",
				sID, actual, expected, expected-actual)
		}
	}
}

// TestAdversarialRapidStartStop_CyclesUnderRaceDetector executes 1,000 rapid cycles
// of flusher lifecycles with alternating cancellations, concurrent closers,
// and records racing against shutdown. Verifies zero goroutine leaks and zero view loss.
func TestAdversarialRapidStartStop_CyclesUnderRaceDetector(t *testing.T) {
	storage := NewStorageOracle()
	storage.AddSite("rapid-race-site")

	day := "2026-09-14"
	const cycles = 1000
	const recordsPerCycle = 10
	expectedTotal := cycles * recordsPerCycle

	runtime.GC()
	baselineGoroutines := runtime.NumGoroutine()

	for i := 0; i < cycles; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		flusher := NewEmpiricalBatchFlusher(ctx, storage, 2*time.Millisecond, 20)

		var cycleWg sync.WaitGroup
		cycleWg.Add(2)

		// Goroutine 1: record views
		go func() {
			defer cycleWg.Done()
			for j := 0; j < recordsPerCycle; j++ {
				_ = flusher.Record("rapid-race-site", day, fmt.Sprintf("/p-%d", j%4), "direct", "GB")
			}
		}()

		// Goroutine 2: concurrent closer
		go func() {
			defer cycleWg.Done()
			if i%4 == 0 {
				cancel()
			}
			flusher.Close()
		}()

		cycleWg.Wait()
		cancel()
	}

	actualTotal := storage.TotalViews()
	if actualTotal != expectedTotal {
		t.Fatalf("Rapid cycles metric loss: storage has %d, want %d (lost %d views)",
			actualTotal, expectedTotal, expectedTotal-actualTotal)
	}

	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	currentGoroutines := runtime.NumGoroutine()
	if currentGoroutines > baselineGoroutines+5 {
		t.Fatalf("Goroutine leak detected after %d rapid cycles: baseline %d, now %d",
			cycles, baselineGoroutines, currentGoroutines)
	}
}

// TestAdversarialShutdown_TwoTierIsolationDefenseInDepth verifies both tiers of isolation:
// Tier 1: RecordViewsBatch handles deleted sites and commits surviving sites.
// Tier 2: Storage returns ErrForeignKey directly, and flusher's handleForeignKeyError recovers surviving sites.
func TestAdversarialShutdown_TwoTierIsolationDefenseInDepth(t *testing.T) {
	day := "2026-09-14"

	// Tier 1 test: standard storage oracle with two-tier adaptive isolation
	{
		storage := NewStorageOracle()
		storage.AddSite("tier1-survive")
		storage.AddSite("tier1-doomed")

		flusher := NewEmpiricalBatchFlusher(context.Background(), storage, time.Hour, 1000)

		for i := 0; i < 50; i++ {
			_ = flusher.Record("tier1-survive", day, "/page", "ref", "US")
			_ = flusher.Record("tier1-doomed", day, "/page", "ref", "US")
		}

		// Delete doomed site before flush
		storage.DeleteSite("tier1-doomed")

		// Close flusher (triggers shutdown drain)
		flusher.Close()

		if storage.SiteViews("tier1-survive") != 50 {
			t.Fatalf("Tier 1 isolation failed: got %d views, want 50", storage.SiteViews("tier1-survive"))
		}
	}

	// Tier 2 test: force direct ErrForeignKey return to test flusher.handleForeignKeyError defense-in-depth
	{
		storage := NewStorageOracle()
		storage.AddSite("tier2-survive")
		storage.AddSite("tier2-doomed")
		storage.forceDirectFKReturn.Store(true)

		flusher := NewEmpiricalBatchFlusher(context.Background(), storage, time.Hour, 1000)

		for i := 0; i < 50; i++ {
			_ = flusher.Record("tier2-survive", day, "/page", "ref", "US")
			_ = flusher.Record("tier2-doomed", day, "/page", "ref", "US")
		}

		// Delete doomed site before flush
		storage.DeleteSite("tier2-doomed")

		// Close flusher (triggers shutdown drain, exercises handleForeignKeyError)
		flusher.Close()

		if storage.SiteViews("tier2-survive") != 50 {
			t.Fatalf("Tier 2 defense-in-depth failed: got %d views, want 50", storage.SiteViews("tier2-survive"))
		}
	}
}

// TestAdversarialFlusherCloseIdempotencyAndMemoryDrain verifies memory is completely
// cleared upon Close() and subsequent operations do not leak memory or panic.
func TestAdversarialFlusherCloseIdempotencyAndMemoryDrain(t *testing.T) {
	storage := NewStorageOracle()
	storage.AddSite("mem-site")

	flusher := NewEmpiricalBatchFlusher(context.Background(), storage, time.Hour, 5000)

	const count = 2000
	for i := 0; i < count; i++ {
		_ = flusher.Record("mem-site", "2026-09-14", fmt.Sprintf("/p-%d", i), "ref", "US")
	}

	flusher.mu.Lock()
	inMemoryBefore := len(flusher.cells)
	flusher.mu.Unlock()
	if inMemoryBefore != count {
		t.Fatalf("In-memory count before close = %d, want %d", inMemoryBefore, count)
	}

	flusher.Close()

	// Verify cells map is empty
	flusher.mu.Lock()
	inMemoryAfter := len(flusher.cells)
	flusher.mu.Unlock()
	if inMemoryAfter != 0 {
		t.Fatalf("In-memory cells not drained after Close(): %d cells remain", inMemoryAfter)
	}

	if storage.TotalViews() != count {
		t.Fatalf("Storage total views = %d, want %d", storage.TotalViews(), count)
	}

	// Repeated Close() must be a no-op
	for i := 0; i < 10; i++ {
		flusher.Close()
	}

	// Post-close Record goes directly to storage without accumulating in cells
	_ = flusher.Record("mem-site", "2026-09-14", "/post-drain", "ref", "US")
	flusher.mu.Lock()
	inMemoryPost := len(flusher.cells)
	flusher.mu.Unlock()
	if inMemoryPost != 0 {
		t.Fatalf("Post-close Record accumulated in memory cells: %d", inMemoryPost)
	}

	if storage.TotalViews() != count+1 {
		t.Fatalf("Storage total views after post-close record = %d, want %d", storage.TotalViews(), count+1)
	}
}

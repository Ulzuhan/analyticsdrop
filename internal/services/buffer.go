package services

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Ulzuhan/analyticsdrop/internal/database"
)

// ErrBufferFull indicates the in-memory aggregation buffer reached its global or per-site cell limit.
var ErrBufferFull = errors.New("aggregation buffer capacity reached")

// CellKey identifies an aggregate counter cell in day_stat.
type CellKey struct {
	SiteID  string
	Day     string
	Path    string
	RefHost string
	Country string
}

// BatchFlusher aggregates incoming views in memory and writes them to SQLite
// in periodic atomic batch transactions. This eliminates SQLite write-lock
// contention and drastically cuts disk I/O under high traffic.
type BatchFlusher struct {
	db              *database.DB
	mu              sync.Mutex
	flushMu         sync.Mutex
	cells           map[CellKey]int
	siteCellCounts  map[string]int
	maxItems        int
	maxBufferCells  int
	maxCellsPerSite int
	ticker          *time.Ticker
	flushCh         chan struct{}
	done            chan struct{}
	wg              sync.WaitGroup
	closeOnce       sync.Once
	closed          atomic.Bool
}

// NewBatchFlusher starts an in-memory aggregation buffer that flushes every
// flushInterval or when the number of distinct cells reaches maxItems.
func NewBatchFlusher(ctx context.Context, db *database.DB, flushInterval time.Duration, maxItems int) *BatchFlusher {
	return NewBatchFlusherWithLimits(ctx, db, flushInterval, maxItems, 0, 0)
}

// NewBatchFlusherWithCap starts an in-memory aggregation buffer with an explicit
// hard upper bound (maxBufferCells) on distinct buffered cells to bound memory usage.
func NewBatchFlusherWithCap(ctx context.Context, db *database.DB, flushInterval time.Duration, maxItems, maxBufferCells int) *BatchFlusher {
	return NewBatchFlusherWithLimits(ctx, db, flushInterval, maxItems, maxBufferCells, 0)
}

// NewBatchFlusherWithLimits starts an in-memory aggregation buffer with both a
// global cell cap (maxBufferCells) and an optional per-site cell cap (maxCellsPerSite)
// to prevent one site from exhausting buffer capacity for other tenants.
func NewBatchFlusherWithLimits(ctx context.Context, db *database.DB, flushInterval time.Duration, maxItems, maxBufferCells, maxCellsPerSite int) *BatchFlusher {
	if flushInterval <= 0 {
		flushInterval = time.Second
	}
	if maxItems <= 0 {
		maxItems = 500
	}
	if maxBufferCells <= 0 {
		maxBufferCells = max(maxItems*20, 10000)
	} else if maxBufferCells < maxItems {
		maxBufferCells = maxItems
	}
	if maxCellsPerSite < 0 {
		maxCellsPerSite = 0
	} else if maxCellsPerSite > maxBufferCells {
		maxCellsPerSite = maxBufferCells
	}
	bf := &BatchFlusher{
		db:              db,
		cells:           make(map[CellKey]int),
		siteCellCounts:  make(map[string]int),
		maxItems:        maxItems,
		maxBufferCells:  maxBufferCells,
		maxCellsPerSite: maxCellsPerSite,
		ticker:          time.NewTicker(flushInterval),
		flushCh:         make(chan struct{}, 1),
		done:            make(chan struct{}),
	}
	bf.wg.Add(1)
	go bf.run(ctx)
	return bf
}

func (bf *BatchFlusher) run(ctx context.Context) {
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

// Record increments the in-memory counter for an aggregate cell.
// If the flusher is closed, it falls back to a synchronous database write
// to guarantee that no metrics are dropped during or after shutdown.
func (bf *BatchFlusher) Record(siteID, day, path, refHost, country string) error {
	if bf.closed.Load() {
		log.Printf("[FLUSHER] record called after flusher closed; direct-writing to DB for site %s", siteID)
		if err := database.RecordView(bf.db, siteID, day, path, refHost, country); err != nil {
			log.Printf("[FLUSHER] direct write failed for site %s: %v", siteID, err)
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
		log.Printf("[FLUSHER] record called after flusher closed; direct-writing to DB for site %s", siteID)
		if err := database.RecordView(bf.db, siteID, day, path, refHost, country); err != nil {
			log.Printf("[FLUSHER] direct write failed for site %s: %v", siteID, err)
			return fmt.Errorf("flusher is closed and direct write failed: %w", err)
		}
		return nil
	}
	if _, exists := bf.cells[key]; !exists {
		if len(bf.cells) >= bf.maxBufferCells || (bf.maxCellsPerSite > 0 && bf.siteCellCounts[siteID] >= bf.maxCellsPerSite) {
			bf.mu.Unlock()
			select {
			case bf.flushCh <- struct{}{}:
			default:
			}
			return ErrBufferFull
		}
		bf.siteCellCounts[siteID]++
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

// EvictSite removes all unwritten aggregate cells for the specified site ID
// from the in-memory buffer (e.g. when a site is deleted).
func (bf *BatchFlusher) EvictSite(siteID string) {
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
	delete(bf.siteCellCounts, siteID)
}

// Flush writes all accumulated aggregate cells to SQLite in a single transaction.
func (bf *BatchFlusher) Flush() {
	bf.flushMu.Lock()
	defer bf.flushMu.Unlock()

	bf.mu.Lock()
	if len(bf.cells) == 0 {
		bf.mu.Unlock()
		return
	}
	toWrite := bf.cells
	bf.cells = make(map[CellKey]int)
	bf.siteCellCounts = make(map[string]int)
	bf.mu.Unlock()

	items := make([]database.AggregatedView, 0, len(toWrite))
	for k, v := range toWrite {
		items = append(items, database.AggregatedView{
			SiteID:  k.SiteID,
			Day:     k.Day,
			Path:    k.Path,
			RefHost: k.RefHost,
			Country: k.Country,
			Views:   v,
		})
	}

	if err := database.RecordViewsBatch(bf.db, items); err != nil {
		log.Printf("[FLUSHER] batch flush of %d aggregate cells failed: %v", len(items), err)

		// On transient failure (e.g. SQLITE_BUSY, disk I/O), merge back the
		// unwritten counts into bf.cells so views are retried on the next tick.
		bf.mergeBack(items)
	}
}

// mergeBack re-adds unwritten aggregate views to bf.cells under bf.mu lock.
func (bf *BatchFlusher) mergeBack(items []database.AggregatedView) {
	bf.mu.Lock()
	defer bf.mu.Unlock()
	dropped := 0
	for _, item := range items {
		k := CellKey{
			SiteID:  item.SiteID,
			Day:     item.Day,
			Path:    item.Path,
			RefHost: item.RefHost,
			Country: item.Country,
		}
		if _, exists := bf.cells[k]; exists {
			bf.cells[k] += item.Views
			continue
		}
		if len(bf.cells) < bf.maxBufferCells && (bf.maxCellsPerSite == 0 || bf.siteCellCounts[item.SiteID] < bf.maxCellsPerSite) {
			bf.cells[k] = item.Views
			bf.siteCellCounts[item.SiteID]++
		} else {
			dropped++
		}
	}
	if dropped > 0 {
		log.Printf("[FLUSHER] dropped %d overflow aggregate cells while merging back at buffer cap (%d global / %d per-site)", dropped, bf.maxBufferCells, bf.maxCellsPerSite)
	}
}

// Close stops the periodic flush loop and flushes all remaining items to disk.
// It is idempotent and safe to call concurrently or multiple times.
func (bf *BatchFlusher) Close() {
	bf.closeOnce.Do(func() {
		bf.closed.Store(true)
		bf.ticker.Stop()
		close(bf.done)
		bf.wg.Wait()
		bf.Flush()
	})
}

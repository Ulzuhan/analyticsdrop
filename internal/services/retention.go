package services

import (
	"context"
	"log"
	"sync"
	"time"

	"github.com/Ulzuhan/analyticsdrop/internal/database"
)

// StartRetention deletes aggregate cells past their promised lifetime,
// hourly. Retention is a product promise, not a cron entry someone has
// to remember: if this loop dies, the data outlives /privacy/.
// wg is optional: if provided, wg.Done() is deferred until StartRetention exits.
func StartRetention(ctx context.Context, db *database.DB, retentionDays int, wg ...*sync.WaitGroup) {
	var group *sync.WaitGroup
	if len(wg) > 0 && wg[0] != nil {
		group = wg[0]
	}
	StartRetentionWithWG(ctx, db, retentionDays, group)
}

// StartRetentionWithWG runs the retention loop and decrements wg on exit if wg is non-nil.
func StartRetentionWithWG(ctx context.Context, db *database.DB, retentionDays int, wg *sync.WaitGroup) {
	if wg != nil {
		defer wg.Done()
	}
	if ctx.Err() != nil {
		return
	}
	PruneOnce(db, retentionDays, time.Now())
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			PruneOnce(db, retentionDays, now)
		}
	}
}

func PruneOnce(db *database.DB, retentionDays int, now time.Time) {
	n, err := database.PruneOld(db, retentionDays, now)
	if err != nil {
		log.Printf("[RETENTION] prune failed: %v", err)
	} else if n > 0 {
		log.Printf("[RETENTION] deleted %d expired aggregate cells", n)
	}

	nAuth, err := database.PruneExpiredAuth(db, now)
	if err != nil {
		log.Printf("[RETENTION] auth prune failed: %v", err)
	} else if nAuth > 0 {
		log.Printf("[RETENTION] deleted %d expired auth sessions/JTIs", nAuth)
	}
}

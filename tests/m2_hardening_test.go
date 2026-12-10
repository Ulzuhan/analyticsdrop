package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ulzuhan/analyticsdrop/internal/auth"
	"github.com/Ulzuhan/analyticsdrop/internal/config"
	"github.com/Ulzuhan/analyticsdrop/internal/database"
	"github.com/Ulzuhan/analyticsdrop/internal/handlers"
	"github.com/Ulzuhan/analyticsdrop/internal/services"
)

func TestMain(m *testing.M) {
	log.SetOutput(io.Discard)
	os.Exit(m.Run())
}

func TestKeyCache_InPlaceUpdateDoesNotEvict(t *testing.T) {
	kc := services.NewKeyCache(5)
	for i := 1; i <= 5; i++ {
		kc.Set(fmt.Sprintf("hash%d", i), fmt.Sprintf("site%d", i))
	}
	if kc.Len() != 5 {
		t.Fatalf("expected 5 entries, got %d", kc.Len())
	}

	// Update existing key multiple times when full
	kc.Set("hash1", "site1_updated")
	kc.Set("hash2", "site2_updated")

	if kc.Len() != 5 {
		t.Fatalf("in-place update should not evict entries, expected len 5, got %d", kc.Len())
	}

	for i := 1; i <= 5; i++ {
		key := fmt.Sprintf("hash%d", i)
		id, ok := kc.Get(key)
		if !ok {
			t.Fatalf("key %s should still exist in cache", key)
		}
		if i == 1 && id != "site1_updated" {
			t.Fatalf("expected site1_updated, got %s", id)
		}
		if i == 2 && id != "site2_updated" {
			t.Fatalf("expected site2_updated, got %s", id)
		}
	}
}

func TestKeyCache_FractionalEvictionOldest20Percent(t *testing.T) {
	kc := services.NewKeyCache(10)
	for i := 1; i <= 10; i++ {
		kc.Set(fmt.Sprintf("hash%d", i), fmt.Sprintf("site%d", i))
	}
	if kc.Len() != 10 {
		t.Fatalf("expected 10 entries, got %d", kc.Len())
	}

	// Inserting 11th key triggers 20% eviction (2 entries evicted: oldest hash1, hash2)
	kc.Set("hash11", "site11")

	// Len should be 10 - 2 + 1 = 9
	if kc.Len() != 9 {
		t.Fatalf("expected len 9 after 20%% eviction, got %d", kc.Len())
	}

	// Oldest 2 keys should be evicted
	if _, ok := kc.Get("hash1"); ok {
		t.Fatalf("hash1 should have been evicted")
	}
	if _, ok := kc.Get("hash2"); ok {
		t.Fatalf("hash2 should have been evicted")
	}

	// Newer keys (hash3..hash10 and hash11) must remain
	for i := 3; i <= 11; i++ {
		key := fmt.Sprintf("hash%d", i)
		if _, ok := kc.Get(key); !ok {
			t.Fatalf("key %s should remain in cache", key)
		}
	}
}

func TestKeyCache_NegativeCachingAndTTL(t *testing.T) {
	ttl := 100 * time.Millisecond
	kc := services.NewKeyCacheWithTTL(10, 10, ttl)

	bogusHash := "bogus_write_key_hash"
	kc.SetNegative(bogusHash)

	if !kc.IsNegative(bogusHash) {
		t.Fatalf("expected IsNegative to return true")
	}

	id, ok := kc.Get(bogusHash)
	if !ok || id != "" {
		t.Fatalf("expected Get on negative entry to return ('', true), got (%q, %v)", id, ok)
	}

	// Wait for TTL expiry
	time.Sleep(ttl + 50*time.Millisecond)

	if kc.IsNegative(bogusHash) {
		t.Fatalf("expected negative cache entry to expire after TTL")
	}

	if _, ok := kc.Get(bogusHash); ok {
		t.Fatalf("expected Get on expired negative entry to return false")
	}
}

func TestKeyCache_NegativeCachePartitioningAndPollutionDefense(t *testing.T) {
	kc := services.NewKeyCacheWithTTL(10, 5, 5*time.Second)

	// Populate positive cache to capacity
	for i := 1; i <= 10; i++ {
		kc.Set(fmt.Sprintf("pos%d", i), fmt.Sprintf("site%d", i))
	}
	if kc.Len() != 10 {
		t.Fatalf("expected positive len 10, got %d", kc.Len())
	}

	// Flood negative cache with 50 bogus keys
	for i := 1; i <= 50; i++ {
		kc.SetNegative(fmt.Sprintf("neg%d", i))
	}

	// Negative cache must be bounded at maxNegEntries
	if kc.NegLen() > 5 {
		t.Fatalf("negative cache exceeded bound 5, got %d", kc.NegLen())
	}

	// Positive cache must NOT be evicted by negative key flood
	if kc.Len() != 10 {
		t.Fatalf("positive cache was polluted/evicted by negative keys: len = %d", kc.Len())
	}
	for i := 1; i <= 10; i++ {
		if _, ok := kc.Get(fmt.Sprintf("pos%d", i)); !ok {
			t.Fatalf("positive key pos%d was lost", i)
		}
	}
}

func TestKeyCache_SetCleansNegative(t *testing.T) {
	kc := services.NewKeyCache(10)
	kc.SetNegative("hash_xyz")

	if !kc.IsNegative("hash_xyz") {
		t.Fatalf("expected IsNegative true")
	}

	// Setting positive value cleans negative state
	kc.Set("hash_xyz", "site_xyz")
	if kc.IsNegative("hash_xyz") {
		t.Fatalf("expected IsNegative false after positive Set")
	}
	if id, ok := kc.Get("hash_xyz"); !ok || id != "site_xyz" {
		t.Fatalf("expected site_xyz, got %s, %v", id, ok)
	}
}

func TestIngestHandler_NegativeCacheProtection(t *testing.T) {
	cfg := config.Load()
	cfg.DBPath = filepath.Join(t.TempDir(), "ingest_neg_test.db")
	db, err := database.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	keyCache := services.NewKeyCache(100)
	router := handlers.NewRouter(cfg, db, auth.NewAuthService(cfg, db), nil, keyCache)

	body, _ := json.Marshal(map[string]string{
		"sid":  "non-existent-site",
		"key":  "bad-key-12345",
		"path": "/test",
	})

	// First request: hits DB, gets 401, populates negative cache
	req1 := httptest.NewRequest(http.MethodPost, "/a/e", bytes.NewReader(body))
	req1.Header.Set("Content-Type", "application/json")
	w1 := httptest.NewRecorder()
	router.ServeHTTP(w1, req1)

	if w1.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w1.Code)
	}

	keyHash := database.KeyHash(cfg.SiteKeyPepper, "bad-key-12345")
	if !keyCache.IsNegative(keyHash) {
		t.Fatalf("expected keyHash to be cached negatively")
	}

	// Second request: served from negative cache directly
	req2 := httptest.NewRequest(http.MethodPost, "/a/e", bytes.NewReader(body))
	req2.Header.Set("Content-Type", "application/json")
	w2 := httptest.NewRecorder()
	router.ServeHTTP(w2, req2)

	if w2.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w2.Code)
	}
}

func TestSchemaIndicesAndQueryPlans(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "schema_idx_test.db")
	db, err := database.Open(dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	// Verify all expected indices exist in sqlite_master
	expectedIndices := []string{
		"idx_day_stat_day",
		"idx_oidc_sessions_sid",
		"idx_oidc_logout_jtis_expiry",
		"idx_oidc_sessions_subject",
		"idx_oidc_sessions_expiry",
		"idx_day_stat_site_day",
		"idx_site_owner_sub",
	}

	for _, idx := range expectedIndices {
		var name string
		err := db.QueryRow(`SELECT name FROM sqlite_master WHERE type='index' AND name=?`, idx).Scan(&name)
		if err != nil {
			t.Fatalf("expected index %s to exist in sqlite_master: %v", idx, err)
		}
	}

	// Verify EXPLAIN QUERY PLAN uses index seeks
	assertQueryPlanUsesIndex := func(query string, args []any, expectedIndex string) {
		rows, err := db.Query("EXPLAIN QUERY PLAN "+query, args...)
		if err != nil {
			t.Fatalf("explain query plan failed for %q: %v", query, err)
		}
		defer rows.Close()

		cols, err := rows.Columns()
		if err != nil {
			t.Fatalf("columns query plan: %v", err)
		}

		found := false
		var lines []string
		for rows.Next() {
			raw := make([][]byte, len(cols))
			dest := make([]any, len(cols))
			for i := range raw {
				dest[i] = &raw[i]
			}
			if err := rows.Scan(dest...); err != nil {
				t.Fatalf("scan query plan: %v", err)
			}
			detail := string(raw[len(raw)-1])
			lines = append(lines, detail)
			if strings.Contains(detail, expectedIndex) {
				found = true
			}
		}
		if !found {
			t.Fatalf("query %q did not use index %s. Plan:\n%s", query, expectedIndex, strings.Join(lines, "\n"))
		}
	}

	assertQueryPlanUsesIndex(
		"DELETE FROM day_stat WHERE day < ?",
		[]any{"2026-09-01"},
		"idx_day_stat_day",
	)

	assertQueryPlanUsesIndex(
		"DELETE FROM oidc_logout_jtis WHERE expires_at <= ?",
		[]any{time.Now().Unix()},
		"idx_oidc_logout_jtis_expiry",
	)

	assertQueryPlanUsesIndex(
		"DELETE FROM oidc_sessions WHERE sid = ?",
		[]any{"some-sid"},
		"idx_oidc_sessions_sid",
	)

	assertQueryPlanUsesIndex(
		"DELETE FROM oidc_sessions WHERE subject = ?",
		[]any{"some-subject"},
		"idx_oidc_sessions_subject",
	)
}

func TestBeginImmediateTransactions(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "begin_imm_test.db")
	db, err := database.Open(dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	// Direct call to BeginImmediate
	tx1, err := db.BeginImmediate()
	if err != nil {
		t.Fatalf("BeginImmediate failed: %v", err)
	}
	if _, err := tx1.Exec(`CREATE TABLE test_imm (id TEXT PRIMARY KEY, val TEXT)`); err != nil {
		t.Fatalf("exec create table: %v", err)
	}
	if err := tx1.Commit(); err != nil {
		t.Fatalf("commit tx1: %v", err)
	}

	// Concurrent writes using BeginImmediateTx
	ctx := context.Background()
	var wg sync.WaitGroup
	errCount := 0
	var errMu sync.Mutex

	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			tx, err := db.BeginImmediateTx(ctx)
			if err != nil {
				errMu.Lock()
				errCount++
				errMu.Unlock()
				return
			}
			defer tx.Rollback()

			_, err = tx.Exec(`INSERT INTO test_imm (id, val) VALUES (?, ?)`, fmt.Sprintf("k_%d", n), fmt.Sprintf("v_%d", n))
			if err != nil {
				errMu.Lock()
				errCount++
				errMu.Unlock()
				return
			}
			if err := tx.Commit(); err != nil {
				errMu.Lock()
				errCount++
				errMu.Unlock()
			}
		}(i)
	}

	wg.Wait()
	if errCount > 0 {
		t.Fatalf("encountered %d errors in concurrent BeginImmediateTx writes", errCount)
	}

	var count int
	if err := db.QueryRow(`SELECT count(*) FROM test_imm`).Scan(&count); err != nil {
		t.Fatalf("count query: %v", err)
	}
	if count != 20 {
		t.Fatalf("expected 20 rows, got %d", count)
	}
}

func TestRetentionShutdownSynchronization(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "retention_sync_test.db")
	db, err := database.Open(dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup

	wg.Add(1)
	go services.StartRetentionWithWG(ctx, db, 30, &wg)

	// Allow loop to start and run initial prune
	time.Sleep(50 * time.Millisecond)

	// Cancel and wait
	cancel()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		// Succeeded promptly
	case <-time.After(2 * time.Second):
		t.Fatalf("StartRetentionWithWG did not exit promptly after context cancellation")
	}

	// Closing db immediately after Wait must succeed without panics or query races
	if err := db.Close(); err != nil {
		t.Fatalf("db.Close failed: %v", err)
	}
}

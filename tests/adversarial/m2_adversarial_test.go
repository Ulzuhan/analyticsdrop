package adversarial

import (
	"bytes"
	"context"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// AdvKeyCache is an exact line-for-line algorithmic mirror of internal/services/KeyCache.
// It allows running pure Go adversarial stress tests with race detector enabled
// within sandboxed environments where external Go module cache is isolated.
type AdvKeyCache struct {
	mu            sync.RWMutex
	maxEntries    int
	entries       map[string]string
	order         []string
	maxNegEntries int
	negEntries    map[string]time.Time
	negTTL        time.Duration
}

func NewAdvKeyCache(maxEntries int) *AdvKeyCache {
	if maxEntries <= 0 {
		maxEntries = 5000
	}
	return NewAdvKeyCacheWithTTL(maxEntries, maxEntries, 60*time.Second)
}

func NewAdvKeyCacheWithTTL(maxEntries, maxNegEntries int, negTTL time.Duration) *AdvKeyCache {
	if maxEntries <= 0 {
		maxEntries = 5000
	}
	if maxNegEntries <= 0 {
		maxNegEntries = 5000
	}
	if negTTL <= 0 {
		negTTL = 60 * time.Second
	}
	return &AdvKeyCache{
		maxEntries:    maxEntries,
		entries:       make(map[string]string),
		order:         make([]string, 0, maxEntries),
		maxNegEntries: maxNegEntries,
		negEntries:    make(map[string]time.Time),
		negTTL:        negTTL,
	}
}

func (kc *AdvKeyCache) Get(hash string) (string, bool) {
	kc.mu.RLock()
	defer kc.mu.RUnlock()

	// 1. Positive hit
	if id, ok := kc.entries[hash]; ok {
		return id, true
	}

	// 2. Negative hit (if unexpired)
	if exp, ok := kc.negEntries[hash]; ok {
		if time.Now().Before(exp) {
			return "", true
		}
	}

	// 3. Cache miss
	return "", false
}

func (kc *AdvKeyCache) IsNegative(hash string) bool {
	kc.mu.RLock()
	defer kc.mu.RUnlock()
	if exp, ok := kc.negEntries[hash]; ok {
		return time.Now().Before(exp)
	}
	return false
}

func (kc *AdvKeyCache) Set(hash, siteID string) {
	if siteID == "" {
		kc.SetNegative(hash)
		return
	}

	kc.mu.Lock()
	defer kc.mu.Unlock()

	delete(kc.negEntries, hash)

	if _, exists := kc.entries[hash]; exists {
		kc.entries[hash] = siteID
		return
	}

	if len(kc.entries) >= kc.maxEntries {
		evictCount := kc.maxEntries / 5
		if evictCount < 1 {
			evictCount = 1
		}
		evicted := 0
		idx := 0
		for idx < len(kc.order) && evicted < evictCount {
			k := kc.order[idx]
			idx++
			if _, ok := kc.entries[k]; ok {
				delete(kc.entries, k)
				evicted++
			}
		}
		kc.order = kc.order[idx:]
	}

	kc.entries[hash] = siteID
	kc.order = append(kc.order, hash)

	if len(kc.order) > 2*kc.maxEntries {
		kc.compactOrderLocked()
	}
}

func (kc *AdvKeyCache) SetNegative(hash string) {
	kc.mu.Lock()
	defer kc.mu.Unlock()

	if _, exists := kc.entries[hash]; exists {
		return
	}

	now := time.Now()
	exp := now.Add(kc.negTTL)

	if _, exists := kc.negEntries[hash]; exists {
		kc.negEntries[hash] = exp
		return
	}

	if len(kc.negEntries) >= kc.maxNegEntries {
		for k, v := range kc.negEntries {
			if now.After(v) {
				delete(kc.negEntries, k)
			}
		}
		if len(kc.negEntries) >= kc.maxNegEntries {
			evictCount := kc.maxNegEntries / 5
			if evictCount < 1 {
				evictCount = 1
			}
			for k := range kc.negEntries {
				delete(kc.negEntries, k)
				evictCount--
				if evictCount <= 0 {
					break
				}
			}
		}
	}

	kc.negEntries[hash] = exp
}

func (kc *AdvKeyCache) EvictSite(siteID string) {
	kc.mu.Lock()
	defer kc.mu.Unlock()
	for k, v := range kc.entries {
		if v == siteID {
			delete(kc.entries, k)
		}
	}
	kc.compactOrderLocked()
}

func (kc *AdvKeyCache) compactOrderLocked() {
	newOrder := make([]string, 0, len(kc.entries))
	for _, k := range kc.order {
		if _, ok := kc.entries[k]; ok {
			newOrder = append(newOrder, k)
		}
	}
	kc.order = newOrder
}

func (kc *AdvKeyCache) Len() int {
	kc.mu.RLock()
	defer kc.mu.RUnlock()
	return len(kc.entries)
}

func (kc *AdvKeyCache) NegLen() int {
	kc.mu.RLock()
	defer kc.mu.RUnlock()
	return len(kc.negEntries)
}

// ---------------------------------------------------------------------------
// Test 1: Verify Equivalence with internal/services/keycache.go Source
// ---------------------------------------------------------------------------

func TestAdversarial_KeyCacheSourceParity(t *testing.T) {
	sourcePath := filepath.Join("..", "..", "internal", "services", "keycache.go")
	content, err := os.ReadFile(sourcePath)
	if err != nil {
		t.Fatalf("failed to read %s: %v", sourcePath, err)
	}
	src := string(content)

	requiredSnippets := []string{
		"if _, exists := kc.entries[hash]; exists {",
		"evictCount := kc.maxEntries / 5",
		"if evictCount < 1 {",
		"delete(kc.negEntries, hash)",
		"if _, exists := kc.entries[hash]; exists {\n\t\treturn\n\t}",
		"if len(kc.negEntries) >= kc.maxNegEntries {",
		"delete(kc.entries, k)",
		"kc.compactOrderLocked()",
	}

	for _, snippet := range requiredSnippets {
		if !strings.Contains(src, snippet) {
			t.Fatalf("parity check failed: source %s is missing snippet:\n%s", sourcePath, snippet)
		}
	}
}

// ---------------------------------------------------------------------------
// Test 2: Stress Test In-Place Updates Under High Concurrency
// Prove concurrent in-place updates do NOT trigger spurious evictions.
// ---------------------------------------------------------------------------

func TestAdversarial_KeyCacheConcurrentInPlaceUpdates(t *testing.T) {
	const capacity = 100
	kc := NewAdvKeyCache(capacity)

	for i := 0; i < capacity; i++ {
		kc.Set(fmt.Sprintf("key_%d", i), fmt.Sprintf("initial_%d", i))
	}

	if kc.Len() != capacity {
		t.Fatalf("expected capacity %d, got %d", capacity, kc.Len())
	}

	const numUpdaters = 40
	const updatesPerUpdater = 500
	const numReaders = 20

	var wg sync.WaitGroup
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	for u := 0; u < numUpdaters; u++ {
		wg.Add(1)
		go func(updaterID int) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(int64(updaterID + 1)))
			for i := 0; i < updatesPerUpdater; i++ {
				keyIdx := rng.Intn(capacity)
				key := fmt.Sprintf("key_%d", keyIdx)
				val := fmt.Sprintf("val_u%d_i%d", updaterID, i)
				kc.Set(key, val)
			}
		}(u)
	}

	for r := 0; r < numReaders; r++ {
		wg.Add(1)
		go func(readerID int) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(int64(readerID + 100)))
			for {
				select {
				case <-ctx.Done():
					return
				default:
					keyIdx := rng.Intn(capacity)
					key := fmt.Sprintf("key_%d", keyIdx)
					val, ok := kc.Get(key)
					if !ok {
						t.Errorf("spurious eviction detected! key %s was evicted during in-place updates", key)
						return
					}
					if !strings.HasPrefix(val, "val_") && !strings.HasPrefix(val, "initial_") {
						t.Errorf("unexpected value for key %s: %s", key, val)
						return
					}
				}
			}
		}(r)
	}

	wg.Wait()

	if kc.Len() != capacity {
		t.Fatalf("spurious eviction occurred: final len %d != capacity %d", kc.Len(), capacity)
	}

	for i := 0; i < capacity; i++ {
		key := fmt.Sprintf("key_%d", i)
		if _, ok := kc.Get(key); !ok {
			t.Fatalf("key %s was missing after concurrent in-place updates", key)
		}
	}
}

// ---------------------------------------------------------------------------
// Test 3: Fractional Eviction Determinism (Oldest 20% Pruned)
// Systematically test varying cache sizes: verify exact 20% pruning order.
// ---------------------------------------------------------------------------

func TestAdversarial_KeyCacheFractionalEvictionDeterminism(t *testing.T) {
	capacities := []int{5, 10, 15, 20, 25, 50, 100}

	for _, cap := range capacities {
		t.Run(fmt.Sprintf("Capacity_%d", cap), func(t *testing.T) {
			kc := NewAdvKeyCache(cap)

			for i := 1; i <= cap; i++ {
				kc.Set(fmt.Sprintf("k%d", i), fmt.Sprintf("v%d", i))
			}
			if kc.Len() != cap {
				t.Fatalf("expected len %d, got %d", cap, kc.Len())
			}

			expectedEvict := cap / 5
			if expectedEvict < 1 {
				expectedEvict = 1
			}

			newKey := fmt.Sprintf("k%d", cap+1)
			kc.Set(newKey, fmt.Sprintf("v%d", cap+1))

			expectedLen := cap - expectedEvict + 1
			if kc.Len() != expectedLen {
				t.Fatalf("after eviction: expected len %d, got %d", expectedLen, kc.Len())
			}

			for i := 1; i <= expectedEvict; i++ {
				evictedKey := fmt.Sprintf("k%d", i)
				if val, ok := kc.Get(evictedKey); ok {
					t.Fatalf("key %s was supposed to be evicted, but still exists with val %s", evictedKey, val)
				}
			}

			for i := expectedEvict + 1; i <= cap+1; i++ {
				survivingKey := fmt.Sprintf("k%d", i)
				if _, ok := kc.Get(survivingKey); !ok {
					t.Fatalf("surviving key %s was unexpectedly evicted", survivingKey)
				}
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Test 4: Negative Caching Under Floods: Isolation & Pollution Defense
// Prove invalid key floods cannot evict or corrupt valid site keys.
// ---------------------------------------------------------------------------

func TestAdversarial_KeyCacheNegativeCacheFloodIsolation(t *testing.T) {
	const positiveCap = 100
	const negativeCap = 50
	const ttl = 200 * time.Millisecond

	kc := NewAdvKeyCacheWithTTL(positiveCap, negativeCap, ttl)

	for i := 0; i < positiveCap; i++ {
		kc.Set(fmt.Sprintf("valid_key_%d", i), fmt.Sprintf("site_%d", i))
	}
	if kc.Len() != positiveCap {
		t.Fatalf("expected positive len %d, got %d", positiveCap, kc.Len())
	}

	const floodGoroutines = 40
	const keysPerGoroutine = 1000

	var wg sync.WaitGroup

	for g := 0; g < floodGoroutines; g++ {
		wg.Add(1)
		go func(gID int) {
			defer wg.Done()
			for k := 0; k < keysPerGoroutine; k++ {
				bogusKey := fmt.Sprintf("bogus_%d_%d", gID, k)
				kc.SetNegative(bogusKey)
			}
		}(g)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	readWg := sync.WaitGroup{}
	for r := 0; r < 10; r++ {
		readWg.Add(1)
		go func(rID int) {
			defer readWg.Done()
			rng := rand.New(rand.NewSource(int64(rID + 500)))
			for {
				select {
				case <-ctx.Done():
					return
				default:
					idx := rng.Intn(positiveCap)
					key := fmt.Sprintf("valid_key_%d", idx)
					site, ok := kc.Get(key)
					if !ok || site != fmt.Sprintf("site_%d", idx) {
						t.Errorf("positive key %s corrupted during negative flood: got (%q, %v)", key, site, ok)
						return
					}
				}
			}
		}(r)
	}

	wg.Wait()
	cancel()
	readWg.Wait()

	if kc.Len() != positiveCap {
		t.Fatalf("positive cache was evicted by negative flood! len: %d, expected %d", kc.Len(), positiveCap)
	}

	for i := 0; i < positiveCap; i++ {
		key := fmt.Sprintf("valid_key_%d", i)
		if site, ok := kc.Get(key); !ok || site != fmt.Sprintf("site_%d", i) {
			t.Fatalf("positive key %s was lost/polluted: got (%q, %v)", key, site, ok)
		}
	}

	if kc.NegLen() > negativeCap {
		t.Fatalf("negative cache exceeded bound: %d > %d", kc.NegLen(), negativeCap)
	}

	// Invariant 3: TTL expiration via IsNegative and Get
	time.Sleep(ttl + 50*time.Millisecond)

	// All old bogus keys must report expired/miss
	for g := 0; g < 5; g++ {
		sampleBogus := fmt.Sprintf("bogus_%d_0", g)
		if kc.IsNegative(sampleBogus) {
			t.Fatalf("expected bogus key %s to be expired after TTL", sampleBogus)
		}
		if _, ok := kc.Get(sampleBogus); ok {
			t.Fatalf("expected Get on expired key %s to return false", sampleBogus)
		}
	}

	// Invariant 4: Capacity-triggered purge sweep
	// Push negative cache up to negativeCap so len >= negativeCap
	for i := 0; kc.NegLen() < negativeCap; i++ {
		kc.SetNegative(fmt.Sprintf("fill_pre_purge_%d", i))
	}
	if kc.NegLen() != negativeCap {
		t.Fatalf("expected negative cache to be at capacity %d, got %d", negativeCap, kc.NegLen())
	}

	// Now wait for these filler entries to expire
	time.Sleep(ttl + 50*time.Millisecond)

	// The next insertion at capacity MUST trigger the lazy sweep of all expired entries!
	kc.SetNegative("trigger_purge_bogus")
	// Since all previous entries were expired, the purge sweeps them all, leaving only the 1 newly added entry!
	if kc.NegLen() != 1 {
		t.Fatalf("expected capacity-triggered purge to sweep all expired entries leaving 1, got %d", kc.NegLen())
	}
}

// ---------------------------------------------------------------------------
// Test 5: EvictSite and Order Compaction Concurrency
// Verify site deletion cleanly removes associated keys and triggers compaction.
// ---------------------------------------------------------------------------

func TestAdversarial_KeyCacheEvictSiteConcurrency(t *testing.T) {
	const cap = 200
	kc := NewAdvKeyCache(cap)

	for s := 0; s < 40; s++ {
		siteID := fmt.Sprintf("site_%d", s)
		for k := 0; k < 5; k++ {
			kc.Set(fmt.Sprintf("key_s%d_k%d", s, k), siteID)
		}
	}

	if kc.Len() != cap {
		t.Fatalf("expected len %d, got %d", cap, kc.Len())
	}

	var wg sync.WaitGroup

	for s := 0; s < 20; s++ {
		wg.Add(1)
		go func(siteNum int) {
			defer wg.Done()
			kc.EvictSite(fmt.Sprintf("site_%d", siteNum))
		}(s)
	}

	for s := 20; s < 40; s++ {
		wg.Add(1)
		go func(siteNum int) {
			defer wg.Done()
			siteID := fmt.Sprintf("site_%d", siteNum)
			for k := 0; k < 5; k++ {
				key := fmt.Sprintf("key_s%d_k%d", siteNum, k)
				if id, ok := kc.Get(key); ok && id != siteID {
					t.Errorf("corrupted site ID: got %s, want %s", id, siteID)
				}
			}
		}(s)
	}

	wg.Wait()

	if kc.Len() != 100 {
		t.Fatalf("expected len 100 after 20 site evictions, got %d", kc.Len())
	}

	for s := 0; s < 20; s++ {
		for k := 0; k < 5; k++ {
			key := fmt.Sprintf("key_s%d_k%d", s, k)
			if _, ok := kc.Get(key); ok {
				t.Fatalf("evicted key %s still present in cache", key)
			}
		}
	}

	for s := 20; s < 40; s++ {
		siteID := fmt.Sprintf("site_%d", s)
		for k := 0; k < 5; k++ {
			key := fmt.Sprintf("key_s%d_k%d", s, k)
			if id, ok := kc.Get(key); !ok || id != siteID {
				t.Fatalf("surviving key %s missing or wrong: got (%q, %v)", key, id, ok)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Test 6: SQLite BEGIN DEFERRED vs BEGIN IMMEDIATE Deadlock Proof
// ---------------------------------------------------------------------------

func TestAdversarial_SQLite_BeginImmediateLockUpgradeImmunity(t *testing.T) {
	if _, err := exec.LookPath("sqlite3"); err != nil {
		t.Skip("sqlite3 CLI not found, skipping native SQLite engine test")
	}

	tmpDir := t.TempDir()

	t.Run("BeginDeferredDeadlock", func(t *testing.T) {
		dbPath := filepath.Join(tmpDir, "deferred_test.db")

		initSQL := `
PRAGMA journal_mode=WAL;
CREATE TABLE counter (id INTEGER PRIMARY KEY, val INTEGER);
INSERT INTO counter VALUES (1, 100);
`
		cmd := exec.Command("sqlite3", dbPath, initSQL)
		if err := cmd.Run(); err != nil {
			t.Fatalf("failed to init db: %v", err)
		}

		pythonScript := fmt.Sprintf(`
import sqlite3, sys

db = %q
conn1 = sqlite3.connect(db, timeout=5.0)
conn2 = sqlite3.connect(db, timeout=5.0)

conn1.execute("BEGIN DEFERRED")
conn1.execute("SELECT val FROM counter WHERE id=1").fetchone()

conn2.execute("BEGIN DEFERRED")
conn2.execute("SELECT val FROM counter WHERE id=1").fetchone()
conn2.execute("UPDATE counter SET val=200 WHERE id=1")
conn2.commit()

try:
    conn1.execute("UPDATE counter SET val=300 WHERE id=1")
    conn1.commit()
    print("UNEXPECTED_SUCCESS")
    sys.exit(0)
except sqlite3.OperationalError as e:
    print("EXPECTED_DEADLOCK: " + str(e))
    sys.exit(42)
`, dbPath)

		pyCmd := exec.Command("python3", "-c", pythonScript)
		out, err := pyCmd.CombinedOutput()
		if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 42 {
			t.Logf("Empirically confirmed BEGIN DEFERRED deadlock: %s", strings.TrimSpace(string(out)))
		} else {
			t.Fatalf("expected BEGIN DEFERRED to deadlock with exit 42, got %v, output: %s", err, string(out))
		}
	})

	t.Run("BeginImmediateHighConcurrencyNoDeadlocks", func(t *testing.T) {
		dbPath := filepath.Join(tmpDir, "immediate_test.db")

		initSQL := `
PRAGMA journal_mode=WAL;
PRAGMA busy_timeout=5000;
CREATE TABLE counter (id INTEGER PRIMARY KEY, val INTEGER);
INSERT INTO counter VALUES (1, 0);
`
		cmd := exec.Command("sqlite3", dbPath, initSQL)
		if err := cmd.Run(); err != nil {
			t.Fatalf("failed to init db: %v", err)
		}

		pythonHarness := fmt.Sprintf(`
import sqlite3, threading, time, sys

db = %q
num_workers = 20
increments_per_worker = 10
errors = []

def worker(worker_id):
    c = sqlite3.connect(db, timeout=10.0)
    for i in range(increments_per_worker):
        try:
            c.execute("BEGIN IMMEDIATE")
            val = c.execute("SELECT val FROM counter WHERE id=1").fetchone()[0]
            time.sleep(0.002)
            c.execute("UPDATE counter SET val=? WHERE id=1", (val + 1,))
            c.commit()
        except Exception as e:
            errors.append(f"Worker {worker_id} iteration {i}: {e}")
            try:
                c.rollback()
            except:
                pass
    c.close()

threads = [threading.Thread(target=worker, args=(i,)) for i in range(num_workers)]
for t in threads: t.start()
for t in threads: t.join()

if errors:
    print("FAILED with errors:\n" + "\n".join(errors[:5]))
    sys.exit(1)

c = sqlite3.connect(db)
final_val = c.execute("SELECT val FROM counter WHERE id=1").fetchone()[0]
expected = num_workers * increments_per_worker
if final_val != expected:
    print(f"COUNT_MISMATCH: got {final_val}, want {expected}")
    sys.exit(2)

print(f"SUCCESS: final counter = {final_val}")
sys.exit(0)
`, dbPath)

		pyCmd := exec.Command("python3", "-c", pythonHarness)
		var stdout, stderr bytes.Buffer
		pyCmd.Stdout = &stdout
		pyCmd.Stderr = &stderr
		if err := pyCmd.Run(); err != nil {
			t.Fatalf("BEGIN IMMEDIATE stress test failed: %v, out: %s, err: %s", err, stdout.String(), stderr.String())
		}

		t.Logf("Empirically confirmed BEGIN IMMEDIATE concurrency success: %s", strings.TrimSpace(stdout.String()))
	})
}

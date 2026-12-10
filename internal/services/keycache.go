package services

import (
	"sync"
	"time"
)

// KeyCache is an in-memory cache mapping site write-key hashes to site IDs.
// It avoids running a SQLite SELECT query on every incoming beacon request,
// mitigating database read contention and pre-auth abuse vectors.
// It also supports bounded negative caching with TTL to neutralize bogus-key DoS floods.
type KeyCache struct {
	mu            sync.RWMutex
	maxEntries    int
	entries       map[string]string
	limits        map[string]int
	order         []string
	maxNegEntries int
	negEntries    map[string]time.Time
	negTTL        time.Duration
	// generation moves on every EvictSite. A database lookup that started
	// before an eviction may have read the row the eviction was about (a
	// rotated or deleted key), so its result is not cached: see SetWithLimitAt.
	generation uint64
}

// NewKeyCache constructs a KeyCache with default bounding and 60s negative TTL.
func NewKeyCache(maxEntries int) *KeyCache {
	if maxEntries <= 0 {
		maxEntries = 5000
	}
	return NewKeyCacheWithTTL(maxEntries, maxEntries, 60*time.Second)
}

// NewKeyCacheWithTTL constructs a KeyCache with explicit bounds and negative TTL.
func NewKeyCacheWithTTL(maxEntries, maxNegEntries int, negTTL time.Duration) *KeyCache {
	if maxEntries <= 0 {
		maxEntries = 5000
	}
	if maxNegEntries <= 0 {
		maxNegEntries = 5000
	}
	if negTTL <= 0 {
		negTTL = 60 * time.Second
	}
	return &KeyCache{
		maxEntries:    maxEntries,
		entries:       make(map[string]string),
		limits:        make(map[string]int),
		order:         make([]string, 0, maxEntries),
		maxNegEntries: maxNegEntries,
		negEntries:    make(map[string]time.Time),
		negTTL:        negTTL,
	}
}

// Get retrieves the site ID for a given key hash if present in cache.
// Returns:
//   - (siteID, true): Positive hit (valid site).
//   - ("", true):     Negative hit (known invalid key within TTL).
//   - ("", false):    Cache miss (key is neither positively nor negatively cached).
func (kc *KeyCache) Get(hash string) (string, bool) {
	id, _, ok := kc.GetWithLimit(hash)
	return id, ok
}

// GetWithLimit retrieves the site ID and optional per-site rate limit override
// for a key hash if present in cache.
func (kc *KeyCache) GetWithLimit(hash string) (string, int, bool) {
	kc.mu.RLock()
	defer kc.mu.RUnlock()

	// 1. Positive hit
	if id, ok := kc.entries[hash]; ok {
		return id, kc.limits[id], true
	}

	// 2. Negative hit (if unexpired)
	if exp, ok := kc.negEntries[hash]; ok {
		if time.Now().Before(exp) {
			return "", 0, true
		}
	}

	// 3. Cache miss
	return "", 0, false
}

// IsNegative returns true if the hash is cached as a negative hit and unexpired.
func (kc *KeyCache) IsNegative(hash string) bool {
	kc.mu.RLock()
	defer kc.mu.RUnlock()
	if exp, ok := kc.negEntries[hash]; ok {
		return time.Now().Before(exp)
	}
	return false
}

// Set stores a positive key hash to site ID mapping in the cache.
// If siteID is empty, it delegates to SetNegative.
func (kc *KeyCache) Set(hash, siteID string) {
	kc.SetWithLimit(hash, siteID, 0)
}

// SetWithLimit stores a positive key hash -> site ID mapping along with the
// site's optional per-minute rate limit override.
func (kc *KeyCache) SetWithLimit(hash, siteID string, rateLimitPerMin int) {
	if siteID == "" {
		kc.SetNegative(hash)
		return
	}
	kc.mu.Lock()
	defer kc.mu.Unlock()
	kc.setLocked(hash, siteID, rateLimitPerMin)
}

// Generation is read before a database lookup and handed to SetWithLimitAt.
func (kc *KeyCache) Generation() uint64 {
	kc.mu.RLock()
	defer kc.mu.RUnlock()
	return kc.generation
}

// SetWithLimitAt caches a lookup only if no site was evicted since generation
// was read. Otherwise a key rotated or deleted while the lookup was in flight
// would be cached again and keep working until evicted for space. It reports
// whether the entry was stored.
func (kc *KeyCache) SetWithLimitAt(generation uint64, hash, siteID string, rateLimitPerMin int) bool {
	if siteID == "" {
		return false
	}
	kc.mu.Lock()
	defer kc.mu.Unlock()
	if kc.generation != generation {
		return false
	}
	kc.setLocked(hash, siteID, rateLimitPerMin)
	return true
}

func (kc *KeyCache) setLocked(hash, siteID string, rateLimitPerMin int) {
	// Clean any negative entry for this key
	delete(kc.negEntries, hash)
	if rateLimitPerMin > 0 {
		kc.limits[siteID] = rateLimitPerMin
	} else {
		delete(kc.limits, siteID)
	}

	// If key already exists, update in-place without triggering eviction
	if _, exists := kc.entries[hash]; exists {
		kc.entries[hash] = siteID
		return
	}

	// Fractional eviction: prune oldest 20% of entries rather than 100% wipe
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

	// Periodically compact order slice if it has accumulated dead references
	if len(kc.order) > 2*kc.maxEntries {
		kc.compactOrderLocked()
	}
}

// SetNegative records a negative lookup for a key hash with a short TTL,
// preventing subsequent requests with the same invalid key from hitting SQLite.
func (kc *KeyCache) SetNegative(hash string) {
	kc.mu.Lock()
	defer kc.mu.Unlock()

	// Do not negatively cache if it is already a valid positive entry
	if _, exists := kc.entries[hash]; exists {
		return
	}

	now := time.Now()
	exp := now.Add(kc.negTTL)

	// If already negatively cached, refresh expiration
	if _, exists := kc.negEntries[hash]; exists {
		kc.negEntries[hash] = exp
		return
	}

	// Bound negative cache
	if len(kc.negEntries) >= kc.maxNegEntries {
		// First pass: purge expired entries
		for k, v := range kc.negEntries {
			if now.After(v) {
				delete(kc.negEntries, k)
			}
		}
		// Second pass: if still at capacity, evict 20% of negative entries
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

// SetNotFound is an alias for SetNegative for backward-compatibility.
func (kc *KeyCache) SetNotFound(hash string) {
	kc.SetNegative(hash)
}

// EvictSite removes all cache entries associated with a site ID (e.g. on deletion or key rotation).
func (kc *KeyCache) EvictSite(siteID string) {
	kc.mu.Lock()
	defer kc.mu.Unlock()
	for k, v := range kc.entries {
		if v == siteID {
			delete(kc.entries, k)
		}
	}
	delete(kc.limits, siteID)
	kc.generation++
	kc.compactOrderLocked()
}

func (kc *KeyCache) compactOrderLocked() {
	newOrder := make([]string, 0, len(kc.entries))
	for _, k := range kc.order {
		if _, ok := kc.entries[k]; ok {
			newOrder = append(newOrder, k)
		}
	}
	kc.order = newOrder
}

// Len returns the number of active positive entries (for inspection and tests).
func (kc *KeyCache) Len() int {
	kc.mu.RLock()
	defer kc.mu.RUnlock()
	return len(kc.entries)
}

// NegLen returns the number of active negative entries (for inspection and tests).
func (kc *KeyCache) NegLen() int {
	kc.mu.RLock()
	defer kc.mu.RUnlock()
	return len(kc.negEntries)
}

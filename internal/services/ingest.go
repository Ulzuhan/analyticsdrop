package services

import (
	"net/url"
	"strings"
	"sync"
	"time"
)

// trackingParams are removed from page query strings before aggregation.
// Removing only the trackers — and leaving the parameters the page needs
// to work — is the whole job. Same list as LinkUp's redirect cleaner.
var trackingParams = map[string]bool{
	"utm_source": true, "utm_medium": true, "utm_campaign": true,
	"utm_term": true, "utm_content": true, "utm_id": true,
	"fbclid": true, "gclid": true, "gbraid": true, "wbraid": true,
	"msclkid": true, "mc_cid": true, "mc_eid": true, "igshid": true,
	"ttclid": true, "twclid": true, "yclid": true, "dclid": true,
	"gad_source": true,
}

// NormalizePath reduces a beacon path to its aggregate cell. It never
// rejects: a beacon must not break the page it measures, so garbage
// folds into "/" instead of failing the request.
func NormalizePath(raw string, allowQuery bool) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || !strings.HasPrefix(raw, "/") {
		return "/"
	}
	// Guard against extreme inputs before query parsing, truncating by runes.
	runes := []rune(raw)
	if len(runes) > 4096 {
		raw = string(runes[:4096])
	}
	path := raw
	if i := strings.IndexByte(path, '#'); i >= 0 {
		path = path[:i]
	}
	var query string
	if i := strings.IndexByte(path, '?'); i >= 0 {
		query = path[i+1:]
		path = path[:i]
	}
	path = strings.TrimRight(path, "/")
	if path == "" {
		path = "/"
	}
	if allowQuery && query != "" {
		if kept := stripTrackingQuery(query); kept != "" {
			path += "?" + kept
		}
	}
	outRunes := []rune(path)
	if len(outRunes) > 500 {
		path = string(outRunes[:500])
	}
	if path == "" {
		return "/"
	}
	return path
}

func stripTrackingQuery(q string) string {
	vals, err := url.ParseQuery(q)
	if err != nil {
		return ""
	}
	for k := range vals {
		if trackingParams[strings.ToLower(k)] {
			delete(vals, k)
		}
	}
	return vals.Encode()
}

// RefHost keeps only the host of the referring page. The full address is
// never stored: knowing a visit came from example.com is the aggregate,
// the exact article is not ours to keep.
func RefHost(ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ""
	}
	u, err := url.Parse(ref)
	if err != nil || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// Limiter budgets writes per site key. Budgeting per visitor would need
// identifying visitors, which the product promises never to do — so the
// budget sits on the key instead. A key that leaks its budget can be
// rotated by deleting and recreating the site.
type Limiter struct {
	mu      sync.Mutex
	perMin  int
	buckets map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

func NewLimiter(perMin int) *Limiter {
	if perMin < 1 {
		perMin = 1
	}
	return &Limiter{perMin: perMin, buckets: map[string]*bucket{}}
}

func (l *Limiter) Allow(key string) bool {
	return l.AllowWithLimit(key, 0)
}

// AllowWithLimit enforces the per-key token bucket using perMin when > 0, or
// the limiter's configured default otherwise.
func (l *Limiter) AllowWithLimit(key string, perMin int) bool {
	limit := l.perMin
	if perMin > 0 {
		limit = perMin
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	b, ok := l.buckets[key]
	if !ok {
		// Cap memory: a flood of distinct keys resets accounting rather
		// than growing the map without bound.
		if len(l.buckets) > 10000 {
			l.buckets = map[string]*bucket{}
		}
		b = &bucket{tokens: float64(limit), last: now}
		l.buckets[key] = b
	}
	elapsed := now.Sub(b.last).Minutes()
	b.tokens += elapsed * float64(limit)
	if b.tokens > float64(limit) {
		b.tokens = float64(limit)
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Evict removes the rate-limit bucket for a deleted site.
func (l *Limiter) Evict(key string) {
	if l == nil || key == "" {
		return
	}
	l.mu.Lock()
	delete(l.buckets, key)
	l.mu.Unlock()
}

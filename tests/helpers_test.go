package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/Ulzuhan/analyticsdrop/internal/auth"
	"github.com/Ulzuhan/analyticsdrop/internal/config"
	"github.com/Ulzuhan/analyticsdrop/internal/database"
	"github.com/Ulzuhan/analyticsdrop/internal/handlers"
	"github.com/Ulzuhan/analyticsdrop/internal/services"
)

// testRouterDev returns a router in DevMode with an active KeyCache for fast testing.
func testRouterDev(t *testing.T) (http.Handler, *config.Config, *database.DB) {
	t.Helper()
	cfg := config.Load()
	cfg.DevMode = true
	cfg.SiteKeyPepper = "test-pepper"
	cfg.DBPath = filepath.Join(t.TempDir(), "test.db")
	db, err := database.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	keyCache := services.NewKeyCache(5000)
	return handlers.NewRouter(cfg, db, auth.NewAuthService(cfg, db), nil, keyCache), cfg, db
}

// testRouterWithFlusher returns a fully-integrated router matching production main.go,
// configured with active BatchFlusher and KeyCache instances. On cleanup, the flusher and db are cleanly closed.
func testRouterWithFlusher(t *testing.T) (http.Handler, *config.Config, *database.DB, *services.BatchFlusher, *services.KeyCache) {
	t.Helper()
	return testRouterWithServices(t, time.Second, 500)
}

// testRouterWithServices returns a fully-integrated router with configurable flushInterval and maxItems.
func testRouterWithServices(t *testing.T, flushInterval time.Duration, maxItems int) (http.Handler, *config.Config, *database.DB, *services.BatchFlusher, *services.KeyCache) {
	t.Helper()
	cfg := config.Load()
	cfg.DevMode = true
	cfg.SiteKeyPepper = "test-pepper"
	cfg.DBPath = filepath.Join(t.TempDir(), "test.db")
	db, err := database.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	keyCache := services.NewKeyCache(5000)
	flusherCtx, cancelFlusher := context.WithCancel(context.Background())
	flusher := services.NewBatchFlusher(flusherCtx, db, flushInterval, maxItems)

	t.Cleanup(func() {
		cancelFlusher()
		flusher.Close()
		db.Close()
	})

	router := handlers.NewRouter(cfg, db, auth.NewAuthService(cfg, db), flusher, keyCache)
	return router, cfg, db, flusher, keyCache
}

// flush triggers an immediate synchronous flush of all accumulated cells in the BatchFlusher.
func flush(t *testing.T, flusher *services.BatchFlusher) {
	t.Helper()
	if flusher != nil {
		flusher.Flush()
	}
}

// flushFlusher is an alias for flush for readability and explicit semantics.
func flushFlusher(t *testing.T, flusher *services.BatchFlusher) {
	t.Helper()
	flush(t, flusher)
}

func doJSON(t *testing.T, r http.Handler, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	return doJSONHeaders(t, r, method, path, body, nil)
}

func doJSONHeaders(t *testing.T, r http.Handler, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var buf *bytes.Reader
	if body == nil {
		buf = bytes.NewReader(nil)
	} else {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		buf = bytes.NewReader(b)
	}
	var req *http.Request
	if body == nil && method == http.MethodGet {
		req = httptest.NewRequest(method, path, nil)
	} else {
		req = httptest.NewRequest(method, path, buf)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec
}

func createSite(t *testing.T, r http.Handler, domain string) (id, key string) {
	t.Helper()
	rec := doJSON(t, r, http.MethodPost, "/s/", map[string]string{"domain": domain})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create site %q = %d, want 201: %s", domain, rec.Code, rec.Body.String())
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("create site body is not JSON: %v", err)
	}
	if body["id"] == "" || body["write_key"] == "" {
		t.Fatalf("create site returned no id/key: %v", body)
	}
	return body["id"], body["write_key"]
}

func postView(t *testing.T, r http.Handler, sid, key, path, ref string, withHeader bool) *httptest.ResponseRecorder {
	t.Helper()
	headers := map[string]string{}
	if withHeader {
		headers["X-Write-Key"] = key
	}
	return doJSONHeaders(t, r, http.MethodPost, "/a/e", map[string]string{
		"sid": sid, "key": key, "path": path, "ref": ref,
	}, headers)
}

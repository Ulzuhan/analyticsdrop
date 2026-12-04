package tests

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Ulzuhan/analyticsdrop/internal/database"
)

func TestDashboardRequiresAuthWithoutDevMode(t *testing.T) {
	r := testRouter(t) // DevMode off, OIDC unset
	req := httptest.NewRequest(http.MethodGet, "/s/", nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("dashboard without IdP = %d, want 401 (never an open panel)", rec.Code)
	}
}

func TestSitesCRUD(t *testing.T) {
	r, _, db := testRouterDev(t)

	rec := doJSON(t, r, http.MethodPost, "/s/", map[string]string{"domain": "  HTTPS://Tienda.Example.COM/tienda "})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	var created map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("create body is not JSON: %v", err)
	}
	if created["domain"] != "tienda.example.com" {
		t.Fatalf("domain = %q, want normalized tienda.example.com", created["domain"])
	}
	if len(created["write_key"]) != 64 {
		t.Fatalf("write_key length = %d, want 64 hex chars", len(created["write_key"]))
	}
	if !strings.Contains(created["note"], "once") {
		t.Fatalf("create should warn the key is shown once: %v", created)
	}
	id := created["id"]

	siteRow, err := database.GetSite(db, id)
	if err != nil {
		t.Fatalf("get created site: %v", err)
	}
	if siteRow.CreatedBy != "dev-user" {
		t.Fatalf("site created_by = %q, want dev-user", siteRow.CreatedBy)
	}

	// Duplicate domain is a conflict, not a second site.
	rec = doJSON(t, r, http.MethodPost, "/s/", map[string]string{"domain": "tienda.example.com"})
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate = %d, want 409", rec.Code)
	}

	// Bad domain is refused.
	rec = doJSON(t, r, http.MethodPost, "/s/", map[string]string{"domain": "not a domain at all!!!"})
	// spaces fail normalization (no dot) -> 400. If it passed, it must not
	// equal an existing site.
	if rec.Code != http.StatusBadRequest && rec.Code != http.StatusConflict {
		t.Fatalf("bad domain = %d, want 400 or 409", rec.Code)
	}

	// List shows it; the key is nowhere in the list.
	req := httptest.NewRequest(http.MethodGet, "/s/", nil)
	listRec := httptest.NewRecorder()
	r.ServeHTTP(listRec, req)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list = %d, want 200", listRec.Code)
	}
	if !strings.Contains(listRec.Body.String(), "tienda.example.com") {
		t.Fatalf("list should contain the domain: %s", listRec.Body.String())
	}
	if strings.Contains(listRec.Body.String(), created["write_key"]) {
		t.Fatalf("list leaks the write key")
	}

	// Detail shows the domain and a zeroed series.
	req = httptest.NewRequest(http.MethodGet, "/s/"+id, nil)
	detRec := httptest.NewRecorder()
	r.ServeHTTP(detRec, req)
	if detRec.Code != http.StatusOK {
		t.Fatalf("detail = %d, want 200: %s", detRec.Code, detRec.Body.String())
	}
	if !strings.Contains(detRec.Body.String(), "0 visitas") {
		t.Fatalf("fresh site should show 0 visitas: %s", detRec.Body.String())
	}

	// Delete, then detail is 404.
	req = httptest.NewRequest(http.MethodDelete, "/s/"+id, nil)
	delRec := httptest.NewRecorder()
	r.ServeHTTP(delRec, req)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("delete = %d, want 204", delRec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "/s/"+id, nil)
	gone := httptest.NewRecorder()
	r.ServeHTTP(gone, req)
	if gone.Code != http.StatusNotFound {
		t.Fatalf("detail after delete = %d, want 404", gone.Code)
	}
}

func TestDetailReflectsIngest(t *testing.T) {
	r, _, _ := testRouterDev(t)
	id, key := createSite(t, r, "shop.example.com")
	for i := 0; i < 5; i++ {
		if rec := postView(t, r, id, key, "/", "", true); rec.Code != http.StatusNoContent {
			t.Fatalf("ingest = %d, want 204", rec.Code)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/s/"+id+"?from=7", nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("detail = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "5 visitas") {
		t.Fatalf("detail should show 5 visitas: %s", rec.Body.String())
	}
}

func TestRetentionDeletesExpiredCells(t *testing.T) {
	_, _, db := testRouterDev(t)
	s, _, err := database.CreateSite(db, "old.example.com", "", "test-pepper")
	if err != nil {
		t.Fatalf("seed site: %v", err)
	}
	oldDay := time.Now().UTC().AddDate(0, 0, -400).Format("2006-01-02")
	today := time.Now().UTC().Format("2006-01-02")
	if _, err := db.Exec(`INSERT INTO day_stat(site_id, day, path, ref_host, country, views)
		VALUES(?, ?, '/', '', '', 10)`, s.ID, oldDay); err != nil {
		t.Fatalf("seed old cell: %v", err)
	}
	if err := database.RecordView(db, s.ID, today, "/", "", ""); err != nil {
		t.Fatalf("seed live cell: %v", err)
	}
	n, err := database.PruneOld(db, 365, time.Now())
	if err != nil {
		t.Fatalf("prune: %v", err)
	}
	if n != 1 {
		t.Fatalf("pruned = %d, want 1 (only the expired cell)", n)
	}
	var left int
	if err := db.QueryRow(`SELECT COUNT(*) FROM day_stat WHERE site_id = ?`, s.ID).Scan(&left); err != nil {
		t.Fatalf("count: %v", err)
	}
	if left != 1 {
		t.Fatalf("cells left = %d, want 1 (the live one)", left)
	}

	// Also test PruneExpiredAuth deletes expired sessions and JTIs.
	past := time.Now().Unix() - 100
	future := time.Now().Unix() + 1000
	if _, err := db.Exec(`INSERT INTO oidc_sessions(id, subject, sid, username, access_token, expires_at)
		VALUES ('s-old', 'sub-old', 'sid-old', 'user-old', 'tok', ?)`, past); err != nil {
		t.Fatalf("seed expired session: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO oidc_sessions(id, subject, sid, username, access_token, expires_at)
		VALUES ('s-live', 'sub-live', 'sid-live', 'user-live', 'tok', ?)`, future); err != nil {
		t.Fatalf("seed live session: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO oidc_logout_jtis(jti, expires_at) VALUES ('jti-old', ?)`, past); err != nil {
		t.Fatalf("seed expired jti: %v", err)
	}
	nAuth, err := database.PruneExpiredAuth(db, time.Now())
	if err != nil {
		t.Fatalf("prune expired auth: %v", err)
	}
	if nAuth != 2 {
		t.Fatalf("pruned auth = %d, want 2 (1 session + 1 jti)", nAuth)
	}
	var sessLeft int
	if err := db.QueryRow(`SELECT COUNT(*) FROM oidc_sessions`).Scan(&sessLeft); err != nil || sessLeft != 1 {
		t.Fatalf("sessions left = %d, want 1", sessLeft)
	}
}

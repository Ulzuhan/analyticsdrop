package database

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

type Site struct {
	ID              string `json:"id"`
	Domain          string `json:"domain"`
	CreatedBy       string `json:"created_by"`
	OwnerSub        string `json:"owner_sub,omitempty"`
	RateLimitPerMin int    `json:"rate_limit_per_min,omitempty"`
	CreatedAt       int64  `json:"created_at"`
}

type StatRow struct {
	Label string `json:"label"`
	Views int    `json:"views"`
}

type DayCount struct {
	Day   string `json:"day"`
	Views int    `json:"views"`
}

type SiteStats struct {
	Total        int        `json:"total"`
	TopPaths     []StatRow  `json:"top_paths"`
	TopRefs      []StatRow  `json:"top_refs"`
	TopCountries []StatRow  `json:"top_countries"`
	Series       []DayCount `json:"series"`
}

// KeyHash binds a write key to its hash. The pepper is defense in depth:
// the table alone never yields a usable key, and a leaked database copy
// cannot be replayed as ingest without it.
func KeyHash(pepper, key string) string {
	sum := sha256.Sum256([]byte(pepper + "\x00" + key))
	return hex.EncodeToString(sum[:])
}

// ErrInvalidDomain indicates the supplied domain failed validation.
var ErrInvalidDomain = errors.New("invalid domain")

func normalizeDomain(raw string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimPrefix(d, "https://")
	d = strings.TrimPrefix(d, "http://")
	if i := strings.IndexByte(d, '/'); i >= 0 {
		d = d[:i]
	}
	d = strings.TrimSuffix(d, ".")
	if d == "" {
		return "", fmt.Errorf("%w: domain is required", ErrInvalidDomain)
	}
	if len(d) > 253 {
		return "", fmt.Errorf("%w: domain must be 253 characters or fewer", ErrInvalidDomain)
	}
	if !strings.Contains(d, ".") && d != "localhost" {
		return "", fmt.Errorf("%w: domain must contain a dot or be localhost", ErrInvalidDomain)
	}
	return d, nil
}

// CreateSite mints a site plus a write key. The plaintext key is returned
// once, at creation: it is never stored and cannot be recovered later.
// Only its hash is persisted.
func CreateSite(db *DB, domain, createdBy, pepper string) (*Site, string, error) {
	return CreateSiteWithOwner(db, domain, "", createdBy, pepper, 0)
}

// CreateSiteWithOwner mints a site bound to an immutable OIDC owner subject (`ownerSub`)
// and an optional per-site rate limit override (`rateLimitPerMin`).
func CreateSiteWithOwner(db *DB, domain, ownerSub, createdBy, pepper string, rateLimitPerMin int) (*Site, string, error) {
	d, err := normalizeDomain(domain)
	if err != nil {
		return nil, "", err
	}
	if rateLimitPerMin < 0 {
		rateLimitPerMin = 0
	}
	keyBytes := make([]byte, 32)
	if _, err := rand.Read(keyBytes); err != nil {
		return nil, "", fmt.Errorf("could not generate write key: %w", err)
	}
	key := hex.EncodeToString(keyBytes)
	s := &Site{
		ID:              uuid.NewString(),
		Domain:          d,
		CreatedBy:       createdBy,
		OwnerSub:        ownerSub,
		RateLimitPerMin: rateLimitPerMin,
		CreatedAt:       time.Now().Unix(),
	}
	_, err = db.Exec(`INSERT INTO site(id, domain, write_key_hash, created_by, owner_sub, rate_limit_per_min, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?)`, s.ID, s.Domain, KeyHash(pepper, key), s.CreatedBy, s.OwnerSub, s.RateLimitPerMin, s.CreatedAt)
	if err != nil {
		return nil, "", err
	}
	return s, key, nil
}

func scanSites(rows *sql.Rows) ([]*Site, error) {
	var out []*Site
	for rows.Next() {
		var s Site
		if err := rows.Scan(&s.ID, &s.Domain, &s.CreatedBy, &s.OwnerSub, &s.RateLimitPerMin, &s.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &s)
	}
	return out, rows.Err()
}

func ListSites(db *DB) ([]*Site, error) {
	rows, err := db.Query(`SELECT id, domain, created_by, owner_sub, rate_limit_per_min, created_at FROM site ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanSites(rows)
}

func ListSitesByOwner(db *DB, ownerSub string) ([]*Site, error) {
	rows, err := db.Query(`SELECT id, domain, created_by, owner_sub, rate_limit_per_min, created_at FROM site WHERE owner_sub = ? ORDER BY created_at ASC`, ownerSub)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanSites(rows)
}

func CountSitesByOwner(db *DB, ownerSub string) (int, error) {
	var n int
	err := db.QueryRow(`SELECT COUNT(*) FROM site WHERE owner_sub = ?`, ownerSub).Scan(&n)
	return n, err
}

func GetSite(db *DB, id string) (*Site, error) {
	var s Site
	err := db.QueryRow(`SELECT id, domain, created_by, owner_sub, rate_limit_per_min, created_at FROM site WHERE id = ?`, id).
		Scan(&s.ID, &s.Domain, &s.CreatedBy, &s.OwnerSub, &s.RateLimitPerMin, &s.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &s, nil
}

func GetSiteByKeyHash(db *DB, hash string) (*Site, error) {
	var s Site
	err := db.QueryRow(`SELECT id, domain, created_by, owner_sub, rate_limit_per_min, created_at FROM site WHERE write_key_hash = ?`, hash).
		Scan(&s.ID, &s.Domain, &s.CreatedBy, &s.OwnerSub, &s.RateLimitPerMin, &s.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// RotateSiteKey mints a fresh write key for an existing site without touching
// historical aggregate cells. The plaintext key is returned once and never stored.
func RotateSiteKey(db *DB, id, pepper string) (string, error) {
	keyBytes := make([]byte, 32)
	if _, err := rand.Read(keyBytes); err != nil {
		return "", fmt.Errorf("could not generate write key: %w", err)
	}
	key := hex.EncodeToString(keyBytes)
	res, err := db.Exec(`UPDATE site SET write_key_hash = ? WHERE id = ?`, KeyHash(pepper, key), id)
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return "", sql.ErrNoRows
	}
	return key, nil
}

func DeleteSite(db *DB, id string) error {
	res, err := db.Exec(`DELETE FROM site WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// DeleteSitesByOwner deletes every site belonging to ownerSub inside an
// immediate write transaction and returns the deleted site IDs for cache eviction.
func DeleteSitesByOwner(db *DB, ownerSub string) ([]string, error) {
	if ownerSub == "" {
		return nil, nil
	}
	tx, err := db.BeginImmediate()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	rows, err := tx.Query(`SELECT id FROM site WHERE owner_sub = ?`, ownerSub)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	if len(ids) == 0 {
		return nil, tx.Commit()
	}
	if _, err := tx.Exec(`DELETE FROM site WHERE owner_sub = ?`, ownerSub); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return ids, nil
}

// CheckReadOnly verifies SQLite is readable via a read-only transaction that
// reads the schema's own tables: a constant query would pass on a database
// file that lost them.
func CheckReadOnly(db *DB) error {
	tx, err := db.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, query := range []string{`SELECT 1 FROM site LIMIT 1`, `SELECT 1 FROM day_stat LIMIT 1`} {
		var ok int
		if err := tx.QueryRow(query).Scan(&ok); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	return nil
}

// RecordView increments exactly one aggregate cell. There is no per-view
// row anywhere in this schema: a view exists only as +1 on a counter.
func RecordView(db *DB, siteID, day, path, refHost, country string) error {
	_, err := db.Exec(`INSERT INTO day_stat(site_id, day, path, ref_host, country, views)
		VALUES(?, ?, ?, ?, ?, 1)
		ON CONFLICT(site_id, day, path, ref_host, country) DO UPDATE SET views = views + 1`,
		siteID, day, path, refHost, country)
	return err
}

type AggregatedView struct {
	SiteID  string
	Day     string
	Path    string
	RefHost string
	Country string
	Views   int
}

// IsForeignKeyError reports whether err represents an SQLite foreign key constraint violation.
func IsForeignKeyError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "foreign key constraint failed") {
		return true
	}
	type coder interface {
		Code() int
	}
	var c coder
	if errors.As(err, &c) {
		code := c.Code()
		if code == 787 || (code&0xff == 19 && strings.Contains(msg, "foreign key")) {
			return true
		}
	}
	return false
}

// RecordViewsBatch increments multiple aggregate cells inside a single database transaction.
// If a foreign key constraint fails (e.g. from a concurrent site deletion), it employs
// two-tier adaptive isolation: partitioning items by SiteID and executing each site partition
// in its own transaction so surviving sites commit cleanly while deleted site views are dropped.
func RecordViewsBatch(db *DB, items []AggregatedView) error {
	if len(items) == 0 {
		return nil
	}

	// 1. Fast Path: Attempt to insert all items in a single transaction.
	err := execViewsBatch(db, items)
	if err == nil {
		return nil
	}

	// 2. If the failure is NOT a foreign key violation (e.g. SQLITE_BUSY, disk error),
	// return immediately so the caller can retry transient errors.
	if !IsForeignKeyError(err) {
		return err
	}

	// 3. Fallback Path: At least one site was deleted. Partition items by SiteID
	// so surviving sites commit cleanly in isolated transactions, eliminating the TOCTOU gap.
	log.Printf("[DB] foreign key violation during RecordViewsBatch: %v; isolating site partitions", err)
	bySite := make(map[string][]AggregatedView)
	for _, it := range items {
		bySite[it.SiteID] = append(bySite[it.SiteID], it)
	}

	if len(bySite) == 1 {
		log.Printf("[DB] all %d views in batch belonged to single deleted site; discarded", len(items))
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
		if err := execViewsBatch(db, siteItems); err != nil {
			if IsForeignKeyError(err) {
				log.Printf("[DB] site %s was deleted; discarded %d pending views", sID, len(siteItems))
				continue
			}
			log.Printf("[DB] transient error saving %d views for site %s: %v", len(siteItems), sID, err)
			if firstTransientErr == nil {
				firstTransientErr = err
			}
		}
	}
	return firstTransientErr
}

// execViewsBatch performs the prepared statement loop in an isolated transaction.
func execViewsBatch(db *DB, items []AggregatedView) error {
	tx, err := db.BeginImmediate()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stmt, err := tx.Prepare(`INSERT INTO day_stat(site_id, day, path, ref_host, country, views)
		VALUES(?, ?, ?, ?, ?, ?)
		ON CONFLICT(site_id, day, path, ref_host, country) DO UPDATE SET views = views + excluded.views`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, it := range items {
		if it.Views <= 0 {
			continue
		}
		if _, err := stmt.Exec(it.SiteID, it.Day, it.Path, it.RefHost, it.Country, it.Views); err != nil {
			return err
		}
	}
	return tx.Commit()
}

type queryer interface {
	Query(query string, args ...any) (*sql.Rows, error)
}

func topN(q queryer, siteID, startDay, col string) ([]StatRow, error) {
	// Column is internal, never user input.
	allowed := map[string]bool{"path": true, "ref_host": true, "country": true}
	if !allowed[col] {
		return nil, fmt.Errorf("invalid stats column")
	}
	rows, err := q.Query(fmt.Sprintf(`SELECT %s, SUM(views) FROM day_stat
		WHERE site_id = ? AND day >= ? GROUP BY %s ORDER BY 2 DESC LIMIT 20`, col, col),
		siteID, startDay)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []StatRow{}
	for rows.Next() {
		var r StatRow
		if err := rows.Scan(&r.Label, &r.Views); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Stats aggregates the window ending today (UTC) in a single read-only
// snapshot transaction. Missing days are returned as zeros so charts never have holes.
func Stats(db *DB, siteID string, days int, now time.Time) (*SiteStats, error) {
	if days != 7 && days != 30 && days != 90 {
		days = 30
	}
	today := now.UTC()
	startDay := today.AddDate(0, 0, -(days - 1)).Format("2006-01-02")

	tx, err := db.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	paths, err := topN(tx, siteID, startDay, "path")
	if err != nil {
		return nil, err
	}
	refs, err := topN(tx, siteID, startDay, "ref_host")
	if err != nil {
		return nil, err
	}
	countries, err := topN(tx, siteID, startDay, "country")
	if err != nil {
		return nil, err
	}

	byDay := map[string]int{}
	rows, err := tx.Query(`SELECT day, SUM(views) FROM day_stat
		WHERE site_id = ? AND day >= ? GROUP BY day`, siteID, startDay)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var day string
		var n int
		if err := rows.Scan(&day, &n); err != nil {
			rows.Close()
			return nil, err
		}
		byDay[day] = n
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	st := &SiteStats{TopPaths: paths, TopRefs: refs, TopCountries: countries}
	for i := days - 1; i >= 0; i-- {
		day := today.AddDate(0, 0, -i).Format("2006-01-02")
		n := byDay[day]
		st.Series = append(st.Series, DayCount{Day: day, Views: n})
		st.Total += n
	}
	return st, nil
}

// PruneOld deletes aggregate cells older than the retention window.
// Aggregates have no payload beyond their promised lifetime: keeping
// them would contradict /privacy/, so deletion is the feature.
func PruneOld(db *DB, retentionDays int, now time.Time) (int64, error) {
	if retentionDays < 1 {
		retentionDays = 1
	}
	cutoff := now.UTC().AddDate(0, 0, -retentionDays).Format("2006-01-02")
	res, err := db.Exec(`DELETE FROM day_stat WHERE day < ?`, cutoff)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// PruneExpiredAuth purges expired OIDC sessions and expired back-channel JTIs.
func PruneExpiredAuth(db *DB, now time.Time) (int64, error) {
	ts := now.Unix()
	res1, err := db.Exec(`DELETE FROM oidc_sessions WHERE expires_at <= ?`, ts)
	if err != nil {
		return 0, err
	}
	res2, err := db.Exec(`DELETE FROM oidc_logout_jtis WHERE expires_at <= ?`, ts)
	if err != nil {
		return 0, err
	}
	n1, _ := res1.RowsAffected()
	n2, _ := res2.RowsAffected()
	return n1 + n2, nil
}

package database

import (
	"fmt"
	"strings"
)

// Privacy invariant: this schema has NO column for IP addresses,
// User-Agents, referrer URLs with query strings, or fingerprints.
// Aggregates only. If you need per-visitor state, you need a
// different product, not a new column here.

func (db *DB) Migrate() error {
	tableQueries := []string{
		`CREATE TABLE IF NOT EXISTS oidc_sessions (
			id TEXT PRIMARY KEY, subject TEXT NOT NULL, sid TEXT NOT NULL,
			username TEXT NOT NULL, access_token TEXT NOT NULL, expires_at INTEGER NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_oidc_sessions_subject ON oidc_sessions(subject);`,
		`CREATE INDEX IF NOT EXISTS idx_oidc_sessions_expiry ON oidc_sessions(expires_at);`,
		`CREATE INDEX IF NOT EXISTS idx_oidc_sessions_sid ON oidc_sessions(sid);`,
		`CREATE TABLE IF NOT EXISTS oidc_logout_jtis (jti TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);`,
		`CREATE INDEX IF NOT EXISTS idx_oidc_logout_jtis_expiry ON oidc_logout_jtis(expires_at);`,
		`CREATE TABLE IF NOT EXISTS site (
			id TEXT PRIMARY KEY, domain TEXT UNIQUE NOT NULL,
			write_key_hash TEXT UNIQUE NOT NULL, created_by TEXT NOT NULL DEFAULT '',
			owner_sub TEXT NOT NULL DEFAULT '',
			rate_limit_per_min INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS day_stat (
			site_id TEXT NOT NULL REFERENCES site(id) ON DELETE CASCADE,
			day TEXT NOT NULL, path TEXT NOT NULL DEFAULT '/',
			ref_host TEXT NOT NULL DEFAULT '', country TEXT NOT NULL DEFAULT '',
			views INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (site_id, day, path, ref_host, country)
		);`,
		`CREATE INDEX IF NOT EXISTS idx_day_stat_site_day ON day_stat(site_id, day DESC);`,
		`CREATE INDEX IF NOT EXISTS idx_day_stat_day ON day_stat(day);`,
	}

	for _, q := range tableQueries {
		if _, err := db.Exec(q); err != nil {
			return fmt.Errorf("migration query failed (%s): %w", q, err)
		}
	}

	if err := db.ensureSiteColumns(); err != nil {
		return err
	}

	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_site_owner_sub ON site(owner_sub);`); err != nil {
		return fmt.Errorf("migration index failed (idx_site_owner_sub): %w", err)
	}
	return nil
}

func (db *DB) ensureSiteColumns() error {
	rows, err := db.Query(`PRAGMA table_info(site)`)
	if err != nil {
		return fmt.Errorf("inspect site table: %w", err)
	}
	defer rows.Close()

	cols := make(map[string]bool)
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull int
		var dflt any
		var pk int
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			return fmt.Errorf("scan site table_info: %w", err)
		}
		cols[strings.ToLower(name)] = true
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate site table_info: %w", err)
	}

	if !cols["owner_sub"] {
		if _, err := db.Exec(`ALTER TABLE site ADD COLUMN owner_sub TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("add owner_sub column: %w", err)
		}
	}
	if !cols["rate_limit_per_min"] {
		if _, err := db.Exec(`ALTER TABLE site ADD COLUMN rate_limit_per_min INTEGER NOT NULL DEFAULT 0`); err != nil {
			return fmt.Errorf("add rate_limit_per_min column: %w", err)
		}
	}
	return nil
}

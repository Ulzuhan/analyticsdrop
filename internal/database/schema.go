package database

import "fmt"

// Privacy invariant: this schema has NO column for IP addresses,
// User-Agents, referrer URLs with query strings, or fingerprints.
// Aggregates only. If you need per-visitor state, you need a
// different product, not a new column here.

func (db *DB) Migrate() error {
	queries := []string{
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

	for _, q := range queries {
		if _, err := db.Exec(q); err != nil {
			return fmt.Errorf("migration query failed (%s): %w", q, err)
		}
	}
	return nil
}

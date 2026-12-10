# ADR 0001: aggregates only, no visitor identifiers

- Status: accepted
- Date: 2026-09-10

## Context

Any analytics can drift into surveillance column by column. The product
promise (like LinkUp's) is: no IPs, no User-Agents, no cookies for
visitors, no fingerprints.

## Decision

Schema holds `(site, day, path, ref_host, country, views)` only.
Rate limits keyed by site write key, never by IP. Country resolved in
flight exclusively from an opt-in trusted edge header (`ANALYTICSDROP_COUNTRY_HEADER`)
validated against official ISO 3166-1 alpha-2 codes, with no visitor IP
reading or storage. CI greps for `RemoteAddr|X-Forwarded-For|X-Real-IP|User-Agent`
in `cmd/` and `internal/`, and AST tests enforce the invariant.

## Consequences

+ `GET /privacy/` and `CONTRATOS.md` state exactly what is stored, verifiable against `internal/database/schema.go`.
- No per-visitor funnels, no session replay — by design, not missing.

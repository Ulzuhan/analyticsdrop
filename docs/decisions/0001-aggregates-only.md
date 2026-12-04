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
flight from a local MMDB and the address discarded. CI greps for
`RemoteAddr|X-Forwarded-For|X-Real-IP` in handlers.

## Consequences

+ `/privacy/` can state exactly what is stored, with code links.
- No per-visitor funnels, no session replay — by design, not missing.

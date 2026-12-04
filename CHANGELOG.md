# Changelog

## v0.3.0 — Milestone 2 (2026-09-10)

Added: OIDC login/callback/logout/me plus back-channel logout on the
dashboard, same pattern as StatusDrop — live UserInfo groups per
request, sealed 12h AES-256-GCM sessions, bootstrap admin rule, and
automatic periodic pruning of expired auth sessions and JTI tokens.
Verified against a synthetic provider in-suite (flow, gating, live
revocation, backchannel + replay rejection, forged rejection, CSRF rejection).

Added: High-throughput in-memory aggregation buffer (`BatchFlusher`)
with non-blocking capacity flush (`flushCh`), serialized atomic transactions
(`RecordViewsBatch`), and in-memory anti-DoS site key cache (`KeyCache`),
eliminating SQLite write-lock contention under heavy traffic.

Added: In-flight trusted reverse-proxy country resolution (`CF-IPCountry`,
`CloudFront-Viewer-Country`, `X-Vercel-IP-Country`, `X-Country`, `X-Geo-Country`)
with strict 2-letter ISO validation, preserving the zero-IP privacy invariant.

Added: CORS preflight (`OPTIONS 204`) and headers on `/a/e`, dynamic endpoint
resolution in `beacon.js`, and toolchain upgrade to Go 1.27.

## v0.2.0 — Milestone 1 (2026-09-10)

Added: real ingest (`POST /a/e` records +1 on an aggregate cell, `204`,
no cookies, no per-view rows), embedded `<1KB` beacon (`/b.js`,
sendBeacon first with key in body, fetch+keepalive fallback with
header), dashboard (`/s/` list, `POST /s/` mint with once-only write
key, `GET /s/{id}?from=` detail with tops + gapless daily series,
`DELETE`), SHA-256 write-key hashes with pepper, per-key rate budget
(120/min, `429 rate_limited`), hourly retention deleting expired cells,
deny-by-default dashboard guard (DEV_MODE loopback allows, no OIDC is
401, OIDC-configured is 501 until Milestone 2). Country column ships
empty, reserved for a future local MMDB lookup.

## v0.1.0 — Milestone 0 (2026-09-10)

Scaffold: compiles, `/healthz`, aggregate-only schema, contracts,
hardened Dockerfile/compose, CI with privacy grep. Domain routes
return `501 not_implemented`.

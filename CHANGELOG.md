# Changelog

Notable changes to AnalyticsDrop. Format based on [Keep a Changelog](https://keepachangelog.com/1.1.0/),
versioning follows [Semantic Versioning](https://semver.org/).

## [0.4.0] - 2026-12-10

The first release published as an image, and the first one deployed through
CI/CD v2. `release/deploy.json` is `manual`: there is no earlier release to
rehearse a return against.

### Upgrading from 0.3.0

- With OIDC configured in `admin` mode, set `ANALYTICSDROP_ADMIN_GROUP` or
  `ANALYTICSDROP_ADMIN_USERS` first, or AnalyticsDrop will not start. Before,
  leaving both empty let every signed-in account administer.
- Country is no longer read from a list of known headers. Name the one header
  your edge writes in `ANALYTICSDROP_COUNTRY_HEADER`; empty records no country.
- Signing out is `POST /auth/logout` only, from the same origin. A `GET` link
  to it stops working.
- `ANALYTICSDROP_OIDC_PROVIDER_NAME` and `ANALYTICSDROP_ENROLL_URL` are gone.
- `/auth/me` no longer returns the session id or the groups.
- The interface is in English.

### Added

- **Access modes.** `ANALYTICSDROP_ACCESS_MODE=admin` (default) is one
  dashboard for its administrators. `multi` lets members of
  `ANALYTICSDROP_REQUIRED_GROUP` manage only their own sites, up to
  `ANALYTICSDROP_MAX_SITES_PER_USER`, with an additive migration
  (`owner_sub`), and `DELETE /s/owner/{sub}` for administrators. Its known
  limits are in `SECURITY.md`.
- **Key rotation.** `POST /s/{id}/rotate-key` issues a new write key, shown
  once; the old one stops at once and the counters stay.
- **Supabase GoTrue as provider:** ID tokens signed `ES256` as well as
  `RS256`, PKCE S256, groups from the access token when UserInfo carries only
  `sub`, the client secret sent in the request body (`client_secret_post`),
  and `ANALYTICSDROP_OIDC_INTERNAL_BASE` to reach the provider by an internal
  address while browsers use the public issuer.
- **`/?sso=1`** sends a browser with a session to the dashboard, and one
  without to sign-in, for links from the other KaiCorp Labs tools.
- **Same-origin protection** (`http.CrossOriginProtection`) on every dashboard
  change and on sign-out; a `Content-Security-Policy` with no script and
  `form-action` limited to the service and the provider; `nosniff`,
  `no-referrer` and `DENY` framing.
- **The beacon** tries `fetch` first (`credentials: 'omit'`, `keepalive`) and
  falls back to `sendBeacon`; `data-spa="true"` counts `pushState` and
  `popstate` navigations. 943 bytes.
- **`GET /readyz`** reads the `site` and `day_stat` tables in a read-only
  transaction, and **`GET /privacy/`** states what is stored, as HTML or JSON.
- **Bounded ingest buffer:** `ANALYTICSDROP_MAX_BUFFER_CELLS` in all and
  `ANALYTICSDROP_MAX_CELLS_PER_SITE` per site (`0` for no per-site cap); over
  either, `/a/e` answers `503` without affecting other sites.
- **KaiCorp Labs chrome:** with `KAICORP_FOOTER_LINKS`, the family's app
  switcher (a native popover, no script) with AnalyticsDrop marked current,
  and the family's footer links. It asks the other tools for SSO only when
  the browser has a session. `ANALYTICSDROP_ACCOUNT_URL` adds "Your account"
  to the dashboard. The mark is embedded and served at
  `/static/kaicorp-mark.png`.
- **Errors as pages:** a browser gets `404` and the dashboard's errors as HTML
  pages; API clients keep the JSON. An account outside the administrators
  gets a page that offers to sign out.
- **One version:** `VERSION` is the only source. The image build passes it to
  the binary (`analyticsdrop version`) and to the
  `org.opencontainers.image.version` label, and the image rehearsal checks
  that both agree.
- **CI/CD v2:** multi-arch images (`amd64` and `arm64`) built on native
  runners, `govulncheck`, a blocking Trivy scan before anything reaches GHCR,
  signed publication with attestation, a rehearsal of the image as uid 10001
  with an OIDC smoke test against a synthetic provider, the return rehearsal
  against the previous release (bootstrap only while there is no release
  tag), and the weekly automatic release with Renovate.

### Fixed

- **A deleted key could come back.** A key lookup that raced a deletion (or
  now a rotation) could cache the old key again; the cache discards lookups
  that started before the change.
- **A database error no longer marks a key invalid.** `/a/e` answers `503`
  and does not cache the failure.

### Changed

- **Dependencies:** go-oidc v3.22.0, go-jose v4.1.8 (fixes a HIGH
  vulnerability), chi v5.5.0, oauth2 v0.38.0, modernc.org/sqlite v1.64.0,
  golang.org/x/sys v0.49.0. Both base images are pinned by digest.
- **Documentation in English:** `README.md`, `DEPLOYMENT.md` (with every
  setting), `SECURITY.md` (with known limits), `CONTRIBUTING.md` and
  `.env.example` match the code; `CONTRATOS.md` is now `CONTRACTS.md`.
- `compose.yaml` and the Makefile pin a release; nothing uses `latest`.

## [0.3.0] - 2026-09-10

Milestone 2.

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

## [0.2.0] - 2026-09-10

Milestone 1.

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

## [0.1.0] - 2026-09-10

Milestone 0.

Scaffold: compiles, `/healthz`, aggregate-only schema, contracts,
hardened Dockerfile/compose, CI with privacy grep. Domain routes
return `501 not_implemented`.

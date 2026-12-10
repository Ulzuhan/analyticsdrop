# Deploying AnalyticsDrop

One container: the Go binary, and SQLite on a volume.

```
your sites ──POST /a/e──▶ reverse proxy (TLS, no X-Forwarded-For) ──▶ 127.0.0.1:3469 ──▶ /data/analyticsdrop.db
```

```bash
cp .env.example .env      # fill it in, see below
install -d -m 0700 ./data && sudo chown 10001:10001 ./data
docker compose up -d
curl -s http://127.0.0.1:3469/readyz
```

`compose.yaml` runs the image read-only, without capabilities, as uid 10001.
Pin a release and its digest in production.

AnalyticsDrop makes no outgoing connection except to your identity provider:
it probes nothing and sends no mail or webhook.

## The proxy

- **Do not forward the visitor's address.** No `X-Forwarded-For`, no
  `X-Real-IP`. AnalyticsDrop never reads them, and CI fails if its code starts
  to; forwarding them only creates a place for an address to leak from.
- **Country, if you want it,** comes from one header your edge writes and
  overwrites on every request: `CF-IPCountry` (Cloudflare),
  `CloudFront-Viewer-Country`, `X-Vercel-IP-Country`, or one you set in Caddy
  or nginx. Name it in `ANALYTICSDROP_COUNTRY_HEADER`. Only a valid ISO 3166-1
  alpha-2 code is counted; anything else is stored as unknown. Leave the
  setting empty unless the edge strips that header from clients, or a visitor
  can choose their own country.
- `/b.js` and `/a/e` must be reachable from the measured sites; `/a/e`
  answers CORS for any origin, because the write key, not the origin, says
  which site a view belongs to.

## Who sees what

- **Public, no sign-in:** `/`, `/privacy/`, `/b.js`, `POST /a/e` with a
  site's write key, and the health probes.
- **The dashboard, `/s/`:** sites, their counters, creating, rotating keys and
  deleting. It requires a session and, in the default `admin` mode, an
  administrator. A signed-in account that is not one gets `403`, as a page
  that offers to sign out.

Write keys are shown once, when a site is created or its key rotated, and are
stored only as a SHA-256 hash with `ANALYTICSDROP_SITE_KEY_PEPPER`. A write key
is public by design: it sits in the HTML of the measured site. It can add
views to that site, and nothing else.

## Identity provider

Any OpenID Connect provider works: Authentik, Keycloak, Zitadel or Supabase
Auth (GoTrue). It guards the dashboard only; counting views needs no sign-in.

- **Discovery** at `<issuer>/.well-known/openid-configuration`. Set
  `ANALYTICSDROP_OIDC_ISSUER` to that issuer. If AnalyticsDrop reaches the
  provider by an internal address, set `ANALYTICSDROP_OIDC_INTERNAL_BASE` as
  well: discovery, keys, token and UserInfo go there, while the browser keeps
  the public issuer.
- **The client:** Authorization Code with PKCE S256, the secret sent in the
  request body (`client_secret_post`), scopes `openid profile email`, ID
  tokens signed `ES256` or `RS256`. Register
  `https://stats.example.com/auth/callback` as redirect URI and
  `https://stats.example.com/api/auth/backchannel-logout` as back-channel
  logout URI.
- **Groups:** read from UserInfo when it carries `groups`, otherwise from the
  access token, verified against the provider's keys. Supabase GoTrue works
  this way: its UserInfo returns only `sub`.

### Administrators

Name them, or AnalyticsDrop refuses to start: in `admin` mode with OIDC
configured, it needs `ANALYTICSDROP_ADMIN_GROUP` or
`ANALYTICSDROP_ADMIN_USERS`.

- `ANALYTICSDROP_ADMIN_GROUP`: members of this group administer. Case does not
  matter. When it is set, `ANALYTICSDROP_ADMIN_USERS` is ignored.
- `ANALYTICSDROP_ADMIN_USERS`: a comma-separated list, matched against
  `preferred_username`, else the email, else the subject.
- `ANALYTICSDROP_REQUIRED_GROUP` (optional): without this group, no session is
  accepted at all. It can be the same group as the admin group.

### Sessions

AnalyticsDrop keeps the access token server-side, sealed with AES-256-GCM, and
asks UserInfo with it on every dashboard request. A revoked token, a revoked
provider session or a deleted user loses access at once, and so does everyone
while the provider does not answer: nothing is granted from a cached copy.
With a provider that carries groups in UserInfo, a removal from the group
takes effect on the next request. With GoTrue, where groups come from the
access token, it takes effect when the provider revokes the token or the
session, or when the token expires.

A session lasts as long as the access token issued at sign-in, and never longer
than 12 hours. Tokens are not refreshed: when it expires, you sign in again.
Signing out and a back-channel logout from the provider end a session;
rotating `ANALYTICSDROP_SESSION_SECRET` ends all of them.

`/?sso=1` sends a browser with a session to `/s/`, and one without to
`/auth/login`. Every sign-in lands on `/s/`.

## Access modes

`ANALYTICSDROP_ACCESS_MODE=admin`, the default, is one dashboard run by its
administrators: they see and manage every site.

`ANALYTICSDROP_ACCESS_MODE=multi` lets every member of
`ANALYTICSDROP_REQUIRED_GROUP` create up to `ANALYTICSDROP_MAX_SITES_PER_USER`
sites of their own and see only those; administrators see all of them, and
`DELETE /s/owner/{sub}` removes everything one account created. Read
[SECURITY.md](SECURITY.md) before opening it to people you do not trust: a
domain is unique across the whole service, so trying to add one that exists
tells you somebody measures it. Without a required group, any account the
provider signs in can create sites, and AnalyticsDrop warns about it at start.

## Health, retention and backup

- `GET /healthz`: the process answers.
- `GET /readyz`: a read-only transaction reads the `site` and `day_stat`
  tables; `503` when the database cannot be read.
- Counters older than `ANALYTICSDROP_RETENTION_DAYS` are deleted by an hourly
  loop inside the service, which also removes expired sessions and replay
  records. No cron entry is needed.
- Backup: `sqlite3 analyticsdrop.db ".backup copy.db"`, then
  `PRAGMA integrity_check` on the copy. Never `cp` a live database with its
  WAL.

## KaiCorp Labs

Set `KAICORP_FOOTER_LINKS` to any value to show the KaiCorp Labs app switcher
in the header and the family's links in the footer. Without it, the footer
only credits KaiCorp Labs. `ANALYTICSDROP_ACCOUNT_URL` adds "Your account" to
the dashboard header.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `ANALYTICSDROP_HOST` | `0.0.0.0` | Listen address |
| `ANALYTICSDROP_PORT` | `3469` | Listen port |
| `ANALYTICSDROP_PUBLIC_HOST` | `localhost:3469` | Public host, used in the tag the dashboard shows (`https://` unless it is local) |
| `ANALYTICSDROP_DB_PATH` | `./data/analyticsdrop.db` | SQLite file (`/data/analyticsdrop.db` in the image) |
| `ANALYTICSDROP_SESSION_SECRET` | random per start | 32 bytes or more; a shorter one is stretched with SHA-256, with a warning |
| `ANALYTICSDROP_SITE_KEY_PEPPER` | — | Secret mixed into write-key hashes; warns when empty |
| `ANALYTICSDROP_OIDC_ISSUER` | — | Provider issuer (`ANALYTICSDROP_OIDC_DISCOVERY_URL` is also read) |
| `ANALYTICSDROP_OIDC_INTERNAL_BASE` | — | Internal address of the provider |
| `ANALYTICSDROP_OIDC_CLIENT_ID`, `ANALYTICSDROP_OIDC_CLIENT_SECRET` | — | OIDC client |
| `ANALYTICSDROP_OIDC_REDIRECT_URI` | `http://localhost:3469/auth/callback` | Must match the provider |
| `ANALYTICSDROP_ACCESS_MODE` | `admin` | `admin` or `multi` |
| `ANALYTICSDROP_ADMIN_GROUP` | — | Group that administers |
| `ANALYTICSDROP_ADMIN_USERS` | — | Users who administer, if there is no group |
| `ANALYTICSDROP_REQUIRED_GROUP` | — | Group every session needs; in `multi`, who may create sites |
| `ANALYTICSDROP_MAX_SITES_PER_USER` | `5` | Sites per account in `multi` |
| `ANALYTICSDROP_ACCOUNT_URL` | — | "Your account" in the dashboard header |
| `ANALYTICSDROP_RETENTION_DAYS` | `365` | Days a counter is kept |
| `ANALYTICSDROP_ALLOW_QUERYSTRING` | `false` | Keep the query string in paths, without tracking parameters |
| `ANALYTICSDROP_COUNTRY_HEADER` | — | Edge header with the visitor's country; empty records none |
| `ANALYTICSDROP_RATE_LIMIT_PER_MIN` | `120` | Views per minute per write key; raise it for busy sites |
| `ANALYTICSDROP_MAX_BUFFER_CELLS` | `10000` | Distinct counters held in memory between writes; `503` when full |
| `ANALYTICSDROP_MAX_CELLS_PER_SITE` | `2000` | The same, per site, so one site cannot fill the buffer; `0` for no per-site cap |
| `KAICORP_FOOTER_LINKS` | — | KaiCorp Labs switcher and footer |
| `ANALYTICSDROP_DEV_MODE` | `false` | Development only; without OIDC it refuses any host but loopback |

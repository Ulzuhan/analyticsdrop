# Contracts — AnalyticsDrop 0.4.0

## The invariant

No visitor addresses, no User-Agents, no visitor cookies, no fingerprints.
Storage holds daily aggregates and nothing else:

| Column | Content |
|---|---|
| `site_id` | The measured site |
| `day` | UTC date, `YYYY-MM-DD` |
| `path` | The page path, normalised: no fragment, no trailing slash, no query unless `ANALYTICSDROP_ALLOW_QUERYSTRING`, and then without tracking parameters; at most 500 characters |
| `ref_host` | Only the host of the referring page, or empty |
| `country` | ISO 3166-1 alpha-2 code from `ANALYTICSDROP_COUNTRY_HEADER`, or empty; never derived from an address |
| `views` | The count for that combination |

Counters older than `ANALYTICSDROP_RETENTION_DAYS` (365 by default) are
deleted by the service's own hourly loop. `internal/database/schema.go` is the
schema; `GET /privacy/` states the same to the public.

## Access modes (`ANALYTICSDROP_ACCESS_MODE`)

- `admin` (default): `/s/` requires an administrator, named by
  `ANALYTICSDROP_ADMIN_GROUP` or `ANALYTICSDROP_ADMIN_USERS`. With OIDC and
  neither set, the service refuses to start; only dev mode signs in without
  them.
- `multi`: members of `ANALYTICSDROP_REQUIRED_GROUP` manage only the sites
  they created (`owner_sub` is their OIDC subject), up to
  `ANALYTICSDROP_MAX_SITES_PER_USER`. Administrators see every site and may
  delete everything one subject owns.

## Errors

API clients get `{"code": "...", "message": "..."}` with the status. A
browser (an `Accept` with `text/html` and without `application/json`) gets the
same error as an HTML page, for unknown routes and for the dashboard.

## Routes

| Method | Route | Auth | Contract |
|---|---|---|---|
| `GET` | `/healthz` | no | `200 {"status":"ok","service":"analyticsdrop"}` |
| `GET` | `/readyz` | no | reads `site` and `day_stat` in a read-only transaction: `200 {"status":"ready","service":"analyticsdrop","sqlite":"ready"}` or `503` |
| `GET` | `/` | no | landing page. With `?sso=1` and OIDC: `303` to `/s/` with a session, to `/auth/login` without |
| `GET` | `/privacy/` | no | what is stored, as HTML, or JSON with `Accept: application/json` |
| `GET` | `/b.js` | no | the beacon, 943 bytes, `Cache-Control: public, max-age=3600`, `Access-Control-Allow-Origin: *`, no `Set-Cookie` |
| `POST` | `/a/e` | site write key | body `{sid, key, path, ref}`; the key may come as `X-Write-Key` instead. Adds one view to the day's counter: `204`, `no-store`, no `Set-Cookie`, CORS `*`. Unknown site or wrong key: `401 invalid_site_key`. Key over its budget: `429 rate_limited`. Buffer full, globally or for that site: `503 service_unavailable`, without affecting other sites. A database error while looking up the key: `503`, and the key is not cached as invalid |
| `OPTIONS` | `/a/e` | no | CORS preflight: `204`, `Access-Control-Allow-*`, `Access-Control-Max-Age: 86400` |
| `GET` | `/s/` | session + access | the sites the caller may see, as HTML or JSON |
| `POST` | `/s/` | session + access + same origin | body `{domain}` (JSON or form): `201 {id, domain, write_key}`. The key is shown once and stored only hashed. Existing domain: `409 domain_exists`. Over the quota in `multi`: `403 site_limit_reached` |
| `GET` | `/s/{id}?from=7\|30\|90` | session + owner or admin | total, top 20 paths, referring hosts and countries, and a daily series without gaps, as HTML or JSON |
| `POST` | `/s/{id}/rotate-key` | session + owner or admin + same origin | a new write key, shown once; the old one stops working at once, the counters stay |
| `DELETE` | `/s/{id}` | session + owner or admin + same origin | `204`; deletes the site with its counters and forgets its key, buffered views and budget. `POST /s/{id}/delete` does the same from the HTML form |
| `DELETE` | `/s/owner/{sub}` | session + admin + same origin | `200 {"deleted": n}`; deletes every site that subject owns |
| `GET` | `/auth/login` | no | Authorization Code with PKCE S256, sealed state cookie |
| `GET` | `/auth/callback` | no | verifies state, nonce and the ID token (`ES256` or `RS256`), checks UserInfo, and lands on `/s/` |
| `GET` | `/auth/me` | session | `{"user_id", "username", "email", "is_admin"}` |
| `POST` | `/auth/logout` | same origin | revokes the session on the server, clears the cookie, `303` to `/` |
| `POST` | `/api/auth/backchannel-logout` | provider signature | `logout_token` (`ES256` or `RS256`) by `sub` and/or `sid`, with `jti` replay protection: `200` or `400` |
| `GET`, `HEAD` | `/static/kaicorp-mark.png` | no | the KaiCorp Labs mark, embedded in the binary |

"Same origin" is Go's `http.CrossOriginProtection`: a cross-site browser
request that changes something is refused with `403`.

Every response carries `Content-Security-Policy` (`default-src 'none'`, no
script, `form-action` limited to the service and the provider's origin),
`X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and
`X-Frame-Options: DENY`.

## The beacon

943 bytes. It finds its endpoint from its own `src` (`data-ep` overrides it)
and sends the path and the referrer with `fetch`, `credentials: 'omit'`,
`keepalive: true` and the key in `X-Write-Key`. Where `fetch` is missing or
fails, it falls back to `navigator.sendBeacon` with a `text/plain` body that
carries the key. With `data-spa="true"` it also counts
`history.pushState` and `popstate` navigations.

Two known imprecisions: a view can count twice when the network fails after
the server counted it and the beacon falls back, and with `data-spa="true"`
every `pushState` counts, even one that only changes the query.

```html
<script defer src="https://stats.example.com/b.js"
  data-sid="<site id>" data-key="<write key>"></script>
```

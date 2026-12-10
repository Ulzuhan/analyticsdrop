# AnalyticsDrop

**Web analytics without cookies, addresses or fingerprints.** Self-hosted, one
Go binary, SQLite.

[![CI](https://github.com/Ulzuhan/analyticsdrop/actions/workflows/ci.yml/badge.svg)](https://github.com/Ulzuhan/analyticsdrop/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/go-1.27%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A 943-byte script counts page views. AnalyticsDrop keeps daily counters per
page, referring host and country, and nothing about who made them.

- **Aggregates only.** Each row is a day, a path, a referring host, a country
  and a count. There are no per-visit rows, no visitor cookie and no visitor
  identifier of any kind. The code never reads a visitor's address or
  User-Agent, and CI fails if it starts to.
- **Country only from your edge.** With `ANALYTICSDROP_COUNTRY_HEADER` set to a
  header your proxy or CDN writes (for example `CF-IPCountry`), the two-letter
  code is counted. Without it, no country is recorded.
- **Sign-in only for the dashboard,** through any OpenID Connect provider and
  limited to an admin group or a list of users. AnalyticsDrop refuses to start
  with OIDC and no administrators named.
- **Retention built in.** Counters older than `ANALYTICSDROP_RETENTION_DAYS`
  (365 by default) are deleted by the service itself.

## Quick start

```bash
ANALYTICSDROP_DEV_MODE=true ANALYTICSDROP_HOST=127.0.0.1 make run   # http://127.0.0.1:3469
```

Dev mode with no OIDC signs you in to the dashboard, and refuses to listen
anywhere but loopback. Create a site at `/s/`, then put its tag on your pages:

```html
<script defer src="https://stats.example.com/b.js"
  data-sid="<site id>" data-key="<write key>"></script>
```

For a real install, copy `.env.example` to `.env`, which `compose.yaml` reads,
and follow [DEPLOYMENT.md](DEPLOYMENT.md). Do not add `X-Forwarded-For` at
your proxy: AnalyticsDrop never reads it, and forwarding an address it does
not need only creates a place for it to leak from.

## Documentation

- [DEPLOYMENT.md](DEPLOYMENT.md): running it, the identity provider, every
  setting.
- [CONTRACTS.md](CONTRACTS.md): what is stored, routes and the beacon.
- [SECURITY.md](SECURITY.md): reporting a vulnerability, known limits.
- [CHANGELOG.md](CHANGELOG.md).

## License

MIT. See [LICENSE](LICENSE).

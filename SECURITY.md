# Security policy

AnalyticsDrop promises aggregates only: no IPs, no User-Agents, no cookies
for visitors, no fingerprints.

## Reporting a vulnerability

Open a [private security advisory](https://github.com/Ulzuhan/analyticsdrop/security/advisories/new).
Do not open a public issue. Expect acknowledgement within 72h.

## In scope, taken seriously

- Anything that stores or exposes a visitor address, User-Agent, full
  referrer URL, or any per-visitor identifier.
- Reaching another account's sites or stats.
- Forging session cookies or site write keys.
- A beacon or proxy configuration that leaks `X-Forwarded-For` into storage.

## Out of scope

- `ANALYTICSDROP_DEV_MODE` outside loopback (refuses to start).
- Adblockers blocking the beacon (that is the user choosing).
- Scanner output without a working demonstration.

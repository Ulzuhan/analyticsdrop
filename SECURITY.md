# Security policy

AnalyticsDrop promises aggregates only: no visitor addresses, no User-Agents,
no visitor cookies, no fingerprints.

## Reporting a vulnerability

Open a [private security advisory](https://github.com/Ulzuhan/analyticsdrop/security/advisories/new).
Do not open a public issue. Expect acknowledgement within 72 hours.

## In scope, taken seriously

- Anything that stores or exposes a visitor address, User-Agent, full
  referrer URL, or any per-visitor identifier.
- Reaching sites or counters that are not yours, or the dashboard without
  being an administrator.
- Forging session cookies, or a write key that works for another site.
- A configuration this repository documents that leaks `X-Forwarded-For`
  into storage.

## Known limits

These are design decisions or open issues, documented so nobody relies on the
opposite:

- **Write keys are public.** They sit in the measured site's HTML, so anyone
  can add views to that site, up to `ANALYTICSDROP_RATE_LIMIT_PER_MIN` per
  minute. Rotating the key stops a key that leaked further than the page.
- **`multi` mode is for people you trust.** A domain is unique across the
  whole service, so `409 domain_exists` tells a member that somebody else
  measures that domain. The per-account quota is checked outside the
  transaction that creates the site, so simultaneous requests can pass it by a
  few. Without `ANALYTICSDROP_REQUIRED_GROUP`, any account the provider signs
  in can create sites. The default `admin` mode has none of these.
- **Group removals with GoTrue.** When UserInfo carries no groups, they come
  from the access token issued at sign-in, so removing someone from the admin
  group takes effect when the provider revokes the token or the session, or
  when the token expires (12 hours at most).
- **Country is only as honest as the edge.** If the configured header can be
  set by clients, they choose the country counted.

## Out of scope

- `ANALYTICSDROP_DEV_MODE` outside loopback (it refuses to start).
- Ad blockers blocking the beacon: that is the visitor's choice.
- Scanner output without a working demonstration.

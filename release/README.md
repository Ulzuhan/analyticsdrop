# Release & CI/CD v2 Contract — AnalyticsDrop

This service follows the KaiCorp Labs CI/CD v2 OCI publication and promotion contract (the same contract as `Ulzuhan/linkup`).

## OCI Contract Labels

Every scanned multi-arch OCI image (`linux/amd64` + `linux/arm64`) must carry:

- `io.kaicorp.analyticsdrop.store-contract=analyticsdrop-sqlite-v1`
- `io.kaicorp.analyticsdrop.data-action=image-only`
- `io.kaicorp.analyticsdrop.auth-contract=oidc-subject-v2`
- `io.kaicorp.analyticsdrop.readiness-contract=sqlite-ro-v1`
- `io.kaicorp.analyticsdrop.rollback-image=<ghcr-digest-or-none-on-bootstrap>`
- `org.opencontainers.image.revision=<git-sha>`
- `org.opencontainers.image.version=<VERSION>`

## Promotion Lanes (`release/deploy.json`)

- `"deploy": "manual"` (with `"reason"`): required for the bootstrap release (`v0.4.0` when no prior signed GHCR tag exists), any contract label change, or any change touching `internal/database/`.
- `"deploy": "auto"`: permitted only once a signed baseline release exists, contracts match, and `internal/database/` did not change since the baseline release.

## Deployment

How a given host runs this image (network, secrets, ingress, probes and backups) belongs to that
host's operations repository, not to this one. The image only promises the contract above.

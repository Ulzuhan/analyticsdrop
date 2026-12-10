# AnalyticsDrop

**Analítica sin cookies, sin IPs, sin huellas.** Self-hosted, un binario Go.

[![CI](https://github.com/Ulzuhan/analyticsdrop/actions/workflows/ci.yml/badge.svg)](https://github.com/Ulzuhan/analyticsdrop/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/go-1.27%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Plausible es lo correcto pero pesado para un servidor. AnalyticsDrop guarda
solo agregados día/path/referrer-host/país. Nunca lee `RemoteAddr`,
`X-Forwarded-For` ni `User-Agent` para guardar. Si lo encuentras guardado,
es un bug y un [report de seguridad](SECURITY.md).

## Estado

**v0.4.0 — Dual-mode + GoTrue + CI/CD v2:**
- **Modo dual (`ANALYTICSDROP_ACCESS_MODE`):** `admin` por defecto (herramienta interna) o `multi` (multi-tenant aislado por `sub` OIDC con cuota por usuario, rotación de `write_key` sin perder histórico y borrado por `owner_sub`).
- **Compatible con GoTrue (`ES256`, PKCE `S256`, grupos en JWT `access_token`, transporte interno `OIDCInternalBase`)** además de Authentik/Keycloak.
- **Aislamiento y resiliencia:** techo de búfer global y por sitio (`BatchFlusher`), `KeyCache` que no envenena caché negativa ante fallos transitorios de BD, `/readyz` SQLite read-only y `/privacy/` público.
- **Beacon `<1KB` (943 bytes):** `fetch` (`credentials:'omit'`, `keepalive:true`) + fallback `sendBeacon` (`text/plain`) y soporte SPA opt-in (`data-spa="true"`).
- **CI/CD v2 multi-arch (`amd64` + `arm64`):** runners nativos, `govulncheck`, Trivy bloqueante antes de GHCR, ensayo en contenedor `uid 10001` y publicación firmada con atestación.

*(Nota: el rate limit `ANALYTICSDROP_RATE_LIMIT_PER_MIN` se aplica por write key —pública en el snippet HTML— o por sitio, nunca por visitante.)*

## Quick start

```bash
cp .env.example .env
make run                  # http://127.0.0.1:3469
```

No pongas `X-Forwarded-For` en el proxy: reenviar una IP a un servicio que
promete no mirarla solo crea un sitio de donde puede fugarse.

## License

MIT. See [LICENSE](LICENSE).

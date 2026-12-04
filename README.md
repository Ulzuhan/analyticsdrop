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

**v0.2.0 Milestone 1:** ingest real (`POST /a/e` → +1 en celda agregada,
`204`, sin cookies), beacon `<1KB` en `/b.js`, dashboard (`/s/`,
detalle con top páginas/orígenes/países + serie diaria), sites con
write keys (hash SHA-256 con pepper, mostrada una sola vez), rate
limit por key (120/min), retención horaria que borra celdas vencidas.

**v0.3.0 Milestone 2:** OIDC con grupos en vivo + back-channel logout en
el dashboard (mismo patrón que LinkUp y StatusDrop). Resolución de país
en vuelo mediante cabeceras perimetrales confiables (`CF-IPCountry`, `X-Country`,
`CloudFront-Viewer-Country`, `X-Vercel-IP-Country`), motor de ingesta
asíncrono con agregación en memoria (`BatchFlusher`) y caché anti-DoS (`KeyCache`).
El ingest nunca toca sesiones y respeta la invariante de privacidad estricta.

## Quick start

```bash
cp .env.example .env
make run                  # http://127.0.0.1:3469
```

No pongas `X-Forwarded-For` en el proxy: reenviar una IP a un servicio que
promete no mirarla solo crea un sitio de donde puede fugarse.

## License

MIT. See [LICENSE](LICENSE).

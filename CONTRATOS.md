# CONTRATOS — AnalyticsDrop v0.3.0

## Invariante

Sin IPs, sin User-Agents, sin cookies de visitante, sin fingerprint.
Agregados día/path/ref_host/country + `views`. Retención 365d (borrado
por el loop de retención, no por cron externo). Columna `country`
resuelta en vuelo a partir de cabeceras perimetrales confiables (`CF-IPCountry`,
`X-Country`, `X-Geo-Country`, `CloudFront-Viewer-Country`, `X-Vercel-IP-Country`)
sin leer, almacenar ni reenviar nunca direcciones IP del visitante.

## Rutas

| Método | Ruta | Auth | Contrato |
|---|---|---|---|
| `GET` | `/healthz` | no | `200 {"status":"ok"}` |
| `GET` | `/b.js` | no | beacon `<1KB` (701 bytes), `sendBeacon` + fallback fetch `credentials:'omit'`, `Cache-Control: public, max-age=3600`, `Access-Control-Allow-Origin: *`, sin `Set-Cookie` |
| `POST` | `/a/e` | site write key | body `{sid, key, path, ref}`; key también aceptada como header `X-Write-Key` (el path fetch la manda; sendBeacon no puede poner headers y la lleva en el body). Normaliza path (sin query salvo flag, trackers fuera), guarda solo host del ref y código de país perimetral. Búfer de agregación en memoria (`BatchFlusher`) y caché anti-DoS (`KeyCache`). CORS habilitado (`Access-Control-Allow-Origin: *`). `204`, sin `Set-Cookie`, `no-store`. Clave mala o ausente: mismo `401 invalid_site_key`. Bucket 120/min por key: `429 rate_limited` |
| `OPTIONS` | `/a/e` | no | preflight CORS para navegadores: `204 No Content`, cabeceras `Access-Control-Allow-*`, `Access-Control-Max-Age: 86400` |
| `GET` | `/s/` | sesión OIDC + grupo admin | dashboard HTML lista sites. Grupos de UserInfo en vivo; sin grupo admin configurado, cualquier autenticado administra (bootstrap) |
| `POST` | `/s/` | sesión OIDC + grupo admin | body `{domain}` → `201 {id, domain, write_key}`. La key se muestra una sola vez y no se almacena. Dominio duplicado: `409 domain_exists` |
| `GET` | `/s/{id}?from=7\|30\|90` | sesión OIDC + grupo admin | detalle HTML: total, top páginas/orígenes/países (20), serie diaria sin huecos |
| `DELETE` | `/s/{id}` | sesión OIDC + grupo admin | `204`; borra en cascada sus agregados e invalida la caché de claves en memoria |
| `GET` | `/auth/login`, `/auth/callback`, `/auth/logout`, `/auth/me` | — | flujo code, cookie sellada AES-GCM 12h, logout revoca en servidor |
| `POST` | `/api/auth/backchannel-logout` | firma IdP | logout_token con sub y/o sid, anti-replay por jti, 200/400 |

## Beacon

`<1KB` (701 bytes), resolución automática de endpoint a partir de `s.src` (`data-ep` opcional),
`sendBeacon` primero con key en body, fallback fetch con `keepalive` + header.
`credentials:'omit'` siempre. Uso:

```html
<script defer src="https://stats.example.com/b.js"
  data-sid="<site-id>" data-key="<write-key>"></script>
```

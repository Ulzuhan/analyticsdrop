# CONTRATOS — AnalyticsDrop v0.4.0

## Invariante

Sin IPs, sin User-Agents, sin cookies de visitante, sin fingerprint.
Agregados día/path/ref_host/country + `views`. Retención 365d (borrado
por el loop de retención, no por cron externo). Columna `country`
resuelta en vuelo únicamente cuando se configura `ANALYTICSDROP_COUNTRY_HEADER`
(desactivada por defecto; p. ej. `CF-IPCountry`, `X-Country`,
`X-Geo-Country`, `CloudFront-Viewer-Country` o `X-Vercel-IP-Country`),
validada contra los 249 códigos ISO 3166-1 alpha-2 y sin leer, almacenar ni
reenviar nunca direcciones IP del visitante.

## Modos de acceso (`ANALYTICSDROP_ACCESS_MODE`)

- `admin` (por defecto): uso interno; `/s/*` exige grupo/usuario admin (o regla bootstrap si no se configuró ninguno).
- `multi`: servicio multi-tenant; los miembros de `ANALYTICSDROP_REQUIRED_GROUP` gestionan únicamente sus sitios (`owner_sub == sub` OIDC) con cuota `ANALYTICSDROP_MAX_SITES_PER_USER` (por defecto `5`). Los administradores mantienen acceso global y borrado por propietario (`DELETE /s/owner/{sub}`).

## Rutas

| Método | Ruta | Auth | Contrato |
|---|---|---|---|
| `GET` | `/healthz` | no | `200 {"status":"ok","service":"analyticsdrop"}` |
| `GET` | `/readyz` | no | verificación read-only SQLite: `200 {"status":"ready","service":"analyticsdrop","sqlite":"ready"}` o `503` |
| `GET` | `/privacy/` | no | declaración pública (HTML o JSON con `Accept: application/json`) del esquema exacto almacenado |
| `GET` | `/b.js` | no | beacon `<1KB` (943 bytes), `fetch` (`credentials:'omit'`, `keepalive:true`) + fallback `sendBeacon` (`text/plain`), soporte SPA opt-in (`data-spa="true"`), `Cache-Control: public, max-age=3600`, `Access-Control-Allow-Origin: *`, sin `Set-Cookie` |
| `POST` | `/a/e` | site write key | body `{sid, key, path, ref}`; key también aceptada como header `X-Write-Key`. Normaliza path (sin query salvo flag, trackers fuera), guarda solo host del ref y código de país perimetral (si `ANALYTICSDROP_COUNTRY_HEADER` está configurado). Búfer en memoria acotado globalmente (`ANALYTICSDROP_MAX_BUFFER_CELLS`) y por sitio (`ANALYTICSDROP_MAX_CELLS_PER_SITE`), devolviendo `503` si se satura sin afectar a otros sitios. Caché anti-DoS (`KeyCache`); errores transitorios de BD devuelven `503` sin envenenar caché negativa. CORS `*`, `204`, sin `Set-Cookie`, `no-store`. Clave mala/ausente: `401 invalid_site_key`. Bucket por key: `429 rate_limited` |
| `OPTIONS` | `/a/e` | no | preflight CORS para navegadores: `204 No Content`, cabeceras `Access-Control-Allow-*`, `Access-Control-Max-Age: 86400` |
| `GET` | `/s/` | sesión OIDC (+ admin o miembro en `multi`) | dashboard HTML (o JSON con `Accept: application/json`) lista sitios propios o globales según rol |
| `POST` | `/s/` | sesión OIDC + CSRF | body `{domain}` (JSON o form) → `201 {id, domain, write_key}`. La key se muestra una sola vez y no se almacena. Dominio duplicado: `409 domain_exists`. Cuota superada: `403 site_limit_reached` |
| `GET` | `/s/{id}?from=7\|30\|90` | sesión OIDC + propietario/admin | detalle HTML (o JSON con `Accept: application/json`): total, top páginas/orígenes/países (20), serie diaria sin huecos |
| `POST` | `/s/{id}/rotate-key` | sesión OIDC + propietario/admin + CSRF | genera nueva write key (mostrada una sola vez), invalida la anterior y purga `KeyCache` sin perder histórico |
| `DELETE` | `/s/{id}` | sesión OIDC + propietario/admin + CSRF | `204`; borra en cascada sus agregados e invalida caché de claves, búfer y rate limiter (`POST /s/{id}/delete` en formularios HTML) |
| `DELETE` | `/s/owner/{sub}` | sesión OIDC + grupo admin + CSRF | `200 {"deleted": n}`; borra todos los sitios del `sub` indicado e invalida sus cachés |
| `GET` | `/auth/login`, `/auth/callback`, `/auth/me` | — | flujo code con PKCE (`S256`), soporte `RS256`+`ES256`, grupos vía `UserInfo` o fallback JWT `access_token`, `OIDCInternalBase` transparente, cookie sellada AES-GCM 12h |
| `POST` | `/auth/logout` | CSRF | revoca la sesión en servidor y limpia cookies |
| `POST` | `/api/auth/backchannel-logout` | firma IdP | logout_token (`RS256`/`ES256`) con sub y/o sid, anti-replay por jti, 200/400 |

## Beacon

`<1KB` (943 bytes), resolución automática de endpoint a partir de `s.src` (`data-ep` opcional),
`fetch` primero con `credentials:'omit'`, `keepalive:true` y header `X-Write-Key`, fallback
`navigator.sendBeacon` con `Blob` `text/plain` (key en el body). Con `data-spa="true"` escucha
`history.pushState` y `popstate`. Uso:

```html
<script defer src="https://stats.example.com/b.js"
  data-sid="<site-id>" data-key="<write-key>"></script>
```

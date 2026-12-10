# Deploying AnalyticsDrop

One container. Go binary, SQLite aggregates on a volume.

```
site ──POST /a/e──▶ reverse proxy (TLS, NO X-Forwarded-For) ──▶ 127.0.0.1:3469
```

Do NOT set `X-Forwarded-For` / `X-Real-IP`. The service promises never to
read them; forwarding only creates a leak site.

### Edge Geolocation (Country)

Si deseas geolocalización agregada por país a nivel perimetral sin comprometer
la privacidad, configura tu CDN o proxy inverso (Cloudflare, AWS CloudFront,
Vercel, Caddy o Nginx) para emitir **una** cabecera confiable y establécela en
`ANALYTICSDROP_COUNTRY_HEADER` (por defecto vacía/desactivada para evitar
spoofing cuando el proxy no limpia otras cabeceras; p. ej. `CF-IPCountry`,
`CloudFront-Viewer-Country`, `X-Vercel-IP-Country`, `X-Country` o
`X-Geo-Country`). AnalyticsDrop validará únicamente el código ISO 3166-1
alpha-2 oficial y jamás inspeccionará direcciones IP.

## Config

- `ANALYTICSDROP_PUBLIC_HOST`, `ANALYTICSDROP_SITE_KEY_PEPPER`, `ANALYTICSDROP_SESSION_SECRET`
- `ANALYTICSDROP_ACCESS_MODE=admin|multi` (`admin` por defecto para uso interno; `multi` para abrir el panel a miembros de `ANALYTICSDROP_REQUIRED_GROUP` con aislamiento por `owner_sub` y cuota `ANALYTICSDROP_MAX_SITES_PER_USER=5`)
- `ANALYTICSDROP_RETENTION_DAYS=365`
- `ANALYTICSDROP_COUNTRY_HEADER` (opcional, cabecera de país confiable)
- `ANALYTICSDROP_MAX_BUFFER_CELLS=10000`, `ANALYTICSDROP_MAX_CELLS_PER_SITE=2000`
- `ANALYTICSDROP_RATE_LIMIT_PER_MIN=120` (presupuesto por write key; al ser pública en el HTML del sitio, ajústalo al alza si el sitio tiene tráfico alto)
- Opcional KaiCorp / Account: `ANALYTICSDROP_ACCOUNT_URL`, `ANALYTICSDROP_ACCOUNT_SESSION_URL`, `KAICORP_FOOTER_LINKS=1`

## Identity

El dashboard exige sesión OIDC con PKCE (`S256`), verificando firmas `RS256` y `ES256`.
Las membresías de grupo se validan en vivo mediante `UserInfo` con fallback al JWT
`access_token` (compatible con Authentik, Keycloak, Zitadel y Supabase GoTrue).
Con `ANALYTICSDROP_OIDC_INTERNAL_BASE`, las llamadas server-to-server (`/jwks`,
`/token`, `/userinfo`) van por la red interna manteniendo el `issuer` público.
Redirect: `https://stats.example.com/auth/callback` y backchannel:
`https://stats.example.com/api/auth/backchannel-logout`. Sesiones de 12h absolutas;
rotar el secret las mata todas.

## Beacon

```html
<script defer src="https://stats.example.com/b.js"
  data-sid="<site-id>" data-key="<write-key>"></script>
```

Añade `data-spa="true"` para registrar transiciones `history.pushState`/`popstate` en SPAs.
`credentials:'omit'`, sin cookies. Path normalizado y parámetros de tracking eliminados.

## Salud, Backup & Retención

- **Sondas:** `GET /healthz` (proceso vivo) y `GET /readyz` (transacción read-only `SELECT 1` en SQLite).
- **Retención nativa:** El servicio ejecuta un bucle interno horario que purga
  automáticamente los agregados más antiguos que `ANALYTICSDROP_RETENTION_DAYS`
  y limpia las sesiones OIDC y tokens JTI expirados.
- **Copias de seguridad:** Realiza copias consistentes con
  `sqlite3 /data/analyticsdrop.db ".backup /backup/analyticsdrop.db"` (nunca usar `cp` en vivo con WAL activo).

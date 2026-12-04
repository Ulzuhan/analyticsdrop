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
Vercel, Caddy o Nginx) para emitir alguna de las siguientes cabeceras confiables:
`CF-IPCountry`, `CloudFront-Viewer-Country`, `X-Vercel-IP-Country`, `X-Country`
o `X-Geo-Country`. AnalyticsDrop leerá únicamente el código ISO de 2 letras
y jamás inspeccionará direcciones IP.

## Config

`ANALYTICSDROP_PUBLIC_HOST`, OIDC issuer (cualquier proveedor conforme:
Authentik, Keycloak, Zitadel o Supabase Auth/GoTrue vía discovery),
`ANALYTICSDROP_SITE_KEY_PEPPER` (hash of write keys),
`ANALYTICSDROP_RETENTION_DAYS=365`.

## Identity

El dashboard exige sesión OIDC con el grupo admin (`groups` en vivo
desde UserInfo; sin grupo configurado rige la regla bootstrap).
El ingest no usa sesiones: solo write keys. Requisitos del proveedor:
discovery estándar en `<issuer>/.well-known/openid-configuration`,
claim `groups` array (o `ANALYTICSDROP_ADMIN_USERS`), redirect
`https://stats.example.com/auth/callback` y backchannel
`https://stats.example.com/api/auth/backchannel-logout`. Sesiones de
12h absolutas; rotar el secret las mata todas.

## Beacon

```html
<script defer src="https://stats.example.com/b.js"
  data-sid="<site-id>" data-key="<write-key>"></script>
```

`credentials:'omit'`, no cookies. Path normalized, tracking params stripped.
El script detecta automáticamente el endpoint `/a/e` de su propio servidor anfitrión.

## Backup & Retención

- **Retención nativa**: El servicio ejecuta un bucle interno horario que purga
  automáticamente los agregados más antiguos que `ANALYTICSDROP_RETENTION_DAYS`
  y limpia las sesiones OIDC y tokens JTI expirados. No requiere configurar tareas cron externas.
- **Copias de seguridad**: Aunque solo se almacenan agregados, realiza copias con
  `sqlite3 /data/analyticsdrop.db ".backup /backup/analyticsdrop.db"` (nunca usar `cp` en vivo con WAL activo).

# authC — Autentikimi AD & JWT/JWKS (CT 142 — 192.168.200.42:4001)

Shërbimi i autentikimit me **Active Directory** (`LDAPS :636`, fallback opsional `LDAP :389`), lëshimit të `Access JWT` (`EdDSA` / `RS256` + `/.well-known/jwks.json`), rotacionit të `Refresh Token` me *reuse detection*, rate-limiting dhe blacklist në **Redis DB 2**.

## Konfigurimi Fillestar

1. Kopjoni `.env.example` në `.env` dhe plotësoni kredencialet realë (`DATABASE_URL`, `REDIS_URL`, `AD_*`, `INTERNAL_SERVICE_TOKEN`).
2. Gjeneroni çelësat asimetrikë JWT (rekomandohet `ed25519`):
   ```bash
   chmod +x scripts/generate-keys.sh
   ./scripts/generate-keys.sh ed25519 ./keys
   ```
   *(Opsional për `RS256`: `./scripts/generate-keys.sh rsa ./keys`.)*
   Kopjoni `JWT_KEY_ID`, `JWT_PRIVATE_KEY_PEM` dhe `JWT_PUBLIC_KEY_PEM` në `.env`. **Mos bëni kurrë commit `keys/` ose `.env`!**
3. Ngritja me Docker:
   ```bash
   docker compose up -d --build
   ```

## Detaje të Sigurisë

- **Zero ruajtje fjalëkalimesh**: `Bind 1` kërkon përdoruesin me `AD_BIND_DN` (least privilege); `Bind 2` verifikon fjalëkalimin direkt me AD.
- **LDAP Injection & `objectGUID`**: Të gjitha filtrat RFC 4515 escape-ohen; `objectGUID` merret me `explicitBufferAttributes: ['objectGUID']` dhe konvertohet nga little-endian binary në UUID RFC 4122.
- **Grupet & Prioriteti**: Lexon `memberOf` dhe grupet rekursive (`LDAP_MATCHING_RULE_IN_CHAIN` me fallback graceful). Prioriteti baze: `IT_Admins > Drejtoria > Mesuesit > Nxenesit`. Override-et `AD_GROUP_*` në `.env` aplikohen kur `env_var_key` është vendosur në `auth.ad_group_mappings`.
- **Cookies**: `access_token` (`Path=/`, 15 min) dhe `refresh_token` (`Path=/api/v1/auth`, 7–14 ditë) — të dyja `HttpOnly; Secure; SameSite=Lax`.
- **Revokimi & Reuse Detection**: Ripërdorimi i një refresh token-i revokon gjithë `family_id` në PostgreSQL dhe Redis. Ndryshimi i rolit përdor `auth:min_role_ver:<uid>` (revokon token-et e vjetra pa bllokuar token-in e ri të sapo-lëshuar). `logout-all` përdor `auth:revoked:user_before:<uid>` + `auth:allow_sid:<newSid>` për rilidhje të menjëhershme.
- **Rate-limiting**: Atomik me Lua script në Redis DB 2 (`LOGIN_RATE_LIMIT_MAX` për `IP+username` dhe `LOGIN_IP_RATE_LIMIT_MAX` për `IP`, e përshtatur për laboratorë shkolle).

## Endpoints

- `GET /.well-known/jwks.json` *(vetëm internal)*
- `GET /healthz`, `GET /readyz` *(PG + Redis + AD bind)*
- `POST /api/v1/auth/login`, `/refresh`, `/logout`, `/logout-all`
- `GET /api/v1/auth/me` *(me cache 60s te klubeve nga `clubC`, degradim i qetë nëse `clubC` kthen 501)*
- `GET /api/v1/auth/sessions`, `DELETE /api/v1/auth/sessions/:sessionId`
- `GET /api/v1/auth/ad-mappings`, `PUT /api/v1/auth/ad-mappings` *(vetëm `Admin`)*
- `GET /internal/users/batch?ids=uuid1,uuid2` *(me `X-Internal-Service-Token`, max 200 UUID)*

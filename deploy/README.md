# Web-Apis2 — production deploy (songs.appjiant.com)

Performance-hardened, Drama-parity stack for a **fresh dedicated DigitalOcean
droplet**. These files are **templates**; real values live only in the droplet's
git-ignored `../.env` / `../secrets.env` — never commit secrets.

## What runs

```
            Internet ──► nginx (host, :443, app-only + bad-bot filter)
                               │  proxy_pass 127.0.0.1:8000
                        ┌──────▼─────── docker compose (deploy/docker-compose.prod.yml) ───────┐
                        │  django (uvicorn x4)   celery_worker   celery_beat                   │
                        │        │  DATABASE_URL -> pgbouncer:6432 (txn pooling)                │
                        │  ┌─────▼─────┐   ┌───────────────┐   ┌──────────────────────────┐    │
                        │  │ pgbouncer │──►│ postgres 16.16 │   │ redis  (cache: nonces +  │    │
                        │  └───────────┘   └───────────────┘   │        counters+catalog) │    │
                        │                                      │ redis-buffers (broker)   │    │
                        │                                      └──────────────────────────┘    │
                        └────────────────────────────────────────────────────────────────────┘
```

Versions pinned to match `D:\Projects\Drama`: `python:3.12-bookworm` (+ hiredis),
`postgres:16.16-bookworm`, `redis:8.12-alpine`, `edoburu/pgbouncer:v1.26.1-p0`.

## Performance / hardening layers (all contract-preserving)

| Layer | Where | Effect |
|---|---|---|
| App-only + bad-bot nginx (okhttp/CFNetwork gate, UA blocklist, rate/conn limits, tiny body caps) | `nginx/web_apis_nginx` | only real app + browser traffic reaches the app |
| PgBouncer (txn) + `CONN_MAX_AGE=60` + no server-side cursors | `docker-compose.prod.yml`, settings | many workers multiplex ~40 real Postgres connections |
| Request-path DB timeouts (statement/lock/idle-tx), web-only | `core/db.py`, settings, `sql/00-request-timeouts.sql` | one slow query fails fast, frees the worker + connection |
| Split durable Redis + bounded pool + hiredis | `redis/*.conf`, `core/cache.py`, Dockerfile | broker isolated from cache; nonces/counters never evicted; C parser |
| ResilientRedisCache (LocMem fallback) | `core/cache.py` | a Redis blip degrades, never 500s |
| Pinned uvicorn workers + MALLOC arena caps + nofile ulimits | `docker-compose.prod.yml` | flat RSS, no "too many clients", high fan-in |

**Redis divergence from Drama (deliberate):** Drama's cache instance is
`allkeys-lru` (disposable). Here the default cache ALSO holds HMAC replay nonces +
quota/floor counters (read via `django.core.cache` across ~30 modules), so it is
**durable (noeviction + AOF)** — LRU-evicting a nonce would be a replay regression.
See `redis/redis.conf`. Broker is a second durable instance (`redis-buffers`).

---

## Phase-2 runbook (on the droplet)

### 0. Prerequisites (once)
```bash
# Docker Engine + compose plugin, nginx, certbot
apt-get update
apt-get install -y nginx certbot python3-certbot-nginx
# Docker: https://docs.docker.com/engine/install/ubuntu/  (get docker-ce + docker-compose-plugin)
docker --version && docker compose version
```
Point DNS: an **A record** `songs.appjiant.com → <droplet IP>` (and AAAA if IPv6).

### 1. Clone  ⟵ YOU DO THIS MANUALLY (personal access token)
```bash
mkdir -p /var/www/generic2 && cd /var/www/generic2
git clone https://github.com/umairmuqeem-miczon/Web-APIs-2.git .
```
> **PAUSE** — tell me when the clone is done and I continue from step 2.
> (The Phase-1 changes in this repo must already be pushed to `main` so the clone
> includes them.)

### 2. Env + dirs
```bash
cd /var/www/generic2
# Build .env from BOTH templates, then fill real values:
cat example.env deploy/.env.prod.example > .env      # edit .env
#   - put real SECRET values in secrets.env (git-ignored), not in .env
mkdir -p staticfiles media /etc/webapis2-secrets      # drop Play Integrity JSON in the last
```

### 3. TLS certificate (before nginx loads the :443 block)
The `web_apis_nginx` `:443` server won't start without a cert, so issue it first
over HTTP (webroot):
```bash
mkdir -p /var/www/html
# minimal temporary :80 vhost that serves ACME (or use certbot --standalone if :80 is free):
certbot certonly --webroot -w /var/www/html -d songs.appjiant.com --agree-tos -m <ops-email> --no-eff-email
```
This creates `/etc/letsencrypt/live/songs.appjiant.com/…` and, on first run,
`options-ssl-nginx.conf` + `ssl-dhparams.pem` (both referenced by the vhost).

### 4. nginx
```bash
cp deploy/nginx/web_apis_nginx /etc/nginx/sites-available/web_apis_nginx
ln -sf /etc/nginx/sites-available/web_apis_nginx /etc/nginx/sites-enabled/web_apis_nginx
rm -f /etc/nginx/sites-enabled/default        # avoid a competing default_server
nginx -t && systemctl reload nginx
```
> Certbot auto-renews; it reloads nginx on renewal.

### 5. Build + start the stack
```bash
cd /var/www/generic2
docker compose -f deploy/docker-compose.prod.yml up -d --build
docker compose -f deploy/docker-compose.prod.yml ps
```
`django` runs `migrate` then `collectstatic` (into the host `staticfiles/` nginx
serves) then uvicorn; `celery_worker` + `celery_beat` attach to `redis-buffers`.

### 6. (Optional) durable DB timeouts behind PgBouncer
```bash
# connect DIRECT to Postgres (not pgbouncer); see sql file header for role setup
psql "postgresql://postgres:<pw>@127.0.0.1:5433/postgres" -v app_role=webapis2_app -f deploy/sql/00-request-timeouts.sql
```

### 7. Country lists (VDM00138)
Without these steps every user gets the global trending and latest lists.
```bash
# 1. Download GeoLite2-Country.mmdb from your MaxMind account and put it beside the Play Integrity JSON.
#    Never commit it (license). To update it, write a new file and rename it over the old one: no restart needed.
cp GeoLite2-Country.mmdb /etc/webapis2-secrets/
# 2. In .env:  VDM00138_GEOIP_DB_PATH=/run/secrets-sa/GeoLite2-Country.mmdb     then restart django
docker compose -f deploy/docker-compose.prod.yml up -d --force-recreate django
# 3. Import the artists (once, about 770 Audius calls), then fetch their songs (up to about 9,000 calls, 30 minutes or more)
docker compose -f deploy/docker-compose.prod.yml exec django python3 manage.py import_vdm00138_artists
docker compose -f deploy/docker-compose.prod.yml exec django python3 manage.py refresh_vdm00138_answers
```
Until the songs of a country are there, its users get the global list. The weekly Celery run keeps them current.

### 8. Verify
```bash
curl -fsS https://songs.appjiant.com/api/health/            # 200
curl -s  -o /dev/null -w '%{http_code}\n' https://songs.appjiant.com/ai/138/tracks/trending   # 444 (no app UA)
curl -s  -A 'okhttp/4.12' -o /dev/null -w '%{http_code}\n' https://songs.appjiant.com/ai/138/tracks/trending  # 401 (needs bearer) — reaches app
# Swagger: https://songs.appjiant.com/api/docs/
docker compose -f deploy/docker-compose.prod.yml logs -f django
```

## Operational notes
- **/admin/** is reachable on the public domain (needed for the live-config rows,
  e.g. `VDM00138PlayIntegrityConfig`). Restrict it to your office/VPN IP with an
  `allow/deny` in the `location /` area if you can.
- **Migrations through PgBouncer**: the `django` boot command runs `migrate` via
  `DATABASE_URL` (→ pgbouncer, txn mode), matching Drama. If a migration ever
  misbehaves under pooling, run it once against direct Postgres (`:5433`).
- **Scale out**, not up: add a second droplet's `127.0.0.1:8000` as another
  `server` line in the `upstream web_apis2 {}` block (the app tier is stateless;
  Postgres+Redis are the shared state).
- Media is expected on DO Spaces/CDN (see `.dockerignore`); the `/media/` alias is
  a harmless local fallback.
- **Network posture:** every container port is loopback-only (`127.0.0.1:…`) or
  internal-only (Redis + PgBouncer have no host port) — nothing but nginx is
  internet-reachable. CORS and `ALLOWED_HOSTS` are scoped to `songs.appjiant.com`;
  admin/CSRF/session cookies are HTTPS-only in prod. Redis has no password (it's on
  an isolated Docker network); if the host is ever multi-tenant, add `requirepass`
  to `redis/*.conf` and `REDIS_URL=redis://:<pw>@redis:6379/0`.

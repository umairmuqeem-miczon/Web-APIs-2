# Web-Apis2

Django project for new AI and app APIs, with the same structure and rules as Web-APIs. Read `CLAUDE.md` first.

| Folder | What it holds |
|---|---|
| `core/` | settings, URLs, cache, HMAC helpers, abuse guard |
| `genora_proxy/` | API projects (`<id>_*.py`) and the helpers they share |
| `generic_apis/` | health check, moderation, Gemini fallback, OpenAI error shield, WebSocket auth |
| `redeem_codes/` | shared promo / redeem-code engine |
| `backend_secrets/` | encrypted key store (`cfg()`) |

Run: `docker compose -f docker-compose.yml up -d --build`, then open `http://localhost:8010/api/docs/`.

Test: `DATABASE_URL="sqlite:///:memory:" python manage.py test`

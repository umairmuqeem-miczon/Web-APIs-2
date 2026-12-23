# Redeem codes (shared engine)

One engine serves a **static redeem code + ON/OFF switch** for several apps. Every project is isolated: its own code and switch,
its own enrolled devices, its own signing prefix, its own URL prefix and its own wrong-guess counters. A code, a device key or a
lockout from one app never has any effect in another. No user accounts, no per-user state, no provider keys.

| Project | URL prefix | Signing scheme | Settings / env prefix |
|---|---|---|---|
| none yet | | | |

Per project (replace `<slug>`):

| Endpoint | Auth | Purpose |
|---|---|---|
| `POST /api/<slug>/auth/challenge` | none (IP-throttled) | one-time enrollment challenge |
| `POST /api/<slug>/auth/enroll` | none (IP-throttled) | register the device key (Android Keystore attestation) |
| `GET /api/<slug>/status` | device signature | `{"redeem_enabled": bool}` — the app shows the Redeem option only when true |
| `POST /api/<slug>/redeem` | device signature | `{"code": "..."}` → `200 {"redeemed": true}` / `400 invalid_code` / `503 redeem_unavailable` / `429 too_many_attempts` |

## Behaviour

| App sends | Answer |
|---|---|
| correct code, switch ON | `200 {"redeemed": true}` |
| wrong code (switch on or off) | `400 invalid_code` (counts as a wrong guess) |
| correct code, switch OFF | `503 redeem_unavailable` (not counted) |
| malformed body / no `code` / over 64 chars | `400 invalid_request` (not counted) |
| no code configured yet | `500 server_error`; `/status` reports `false` |
| device or IP out of wrong guesses | `429 too_many_attempts` + `Retry-After` (checked first, so it also stops the correct code) |

The comparison ignores case, spaces and dashes and is constant-time. The code is never logged, echoed or returned.

## Where a project's two values live

One row per project in Django admin → **redeem-code settings** (`redeem_config`): `code`, `enabled`, plus read-only
`redeem_count` and `last_redeemed_at`. The row is the source of truth once it exists; before that the env values
`<ID>_REDEEM_CODE` / `<ID>_REDEEM_ENABLED` apply. Changes take effect immediately (no redeploy).

## Authentication

Android Keystore device signature (`device_auth/`, same scheme as Vidow and Offline Drama): headers `X-Device-Id`,
`X-Timestamp`, `X-Nonce`, `X-Signature`; canonical string
`<scheme> \n METHOD \n path \n query \n deviceId \n timestamp \n nonce \n sha256hex(body)`. No HMAC, no Play Integrity.
Attestation enforcement defaults to **off** per project (monitor mode): devices enroll and the result is recorded, nothing is rejected.

## Configuration (env, per project `<ID>`)

| Variable | Default | Purpose |
|---|---|---|
| `<ID>_REDEEM_CODE`, `<ID>_REDEEM_ENABLED` | empty / false | starting values before the admin row exists. The code must be at most 5 digits, only 2-9 (no 0, no 1); anything else is refused in admin, ignored from the env, and `manage.py check` fails |
| `<ID>_MAX_WRONG_ATTEMPTS`, `<ID>_MAX_WRONG_ATTEMPTS_PER_IP`, `<ID>_ATTEMPT_WINDOW_SECONDS` | 5, 30, 3600 | wrong-guess limiter |
| `<ID>_ENFORCE_ATTESTATION`, `<ID>_REQUIRE_HARDWARE_SECURITY` | false, false | device attestation enforcement |
| `<ID>_ENROLL_CHALLENGE_RATE`, `<ID>_ENROLL_RATE` | `60/hour`, `20/hour` | per-IP enrollment throttles |

## Adding another app

1. Add one `Project(id=..., slug=..., scheme=..., name=...)` line to `projects.py` (id, slug and scheme must be unique).
2. Copy a settings block in `core/settings.py` and an env block in `example.env`, renamed to `<ID>_*`.
3. Done: the URLs, Swagger tag, signing scheme and tests exist automatically (tests run once per registered project). No new
   tables or migrations.
4. Docs/Postman: derive them from an existing project's (see the other apps' docs).

## Deploying

```bash
python manage.py migrate        # creates redeem_device, redeem_enrollment_challenge, redeem_config
```

Then open Django admin → redeem-code settings, add the project's row, set its code and turn the switch on. Cron (hourly or daily)
to keep the challenge table small: `python manage.py purge_redeem_challenges`.

## Tests

```bash
DATABASE_URL="sqlite:///:memory:" python manage.py test redeem_codes
```

`test_device_auth.py` (enrollment + signature checking) and `test_redeem.py` (outcomes, normalization, DB row versus env
defaults, lockout, counter, status, unauthenticated access) run once per project; `test_isolation.py` proves one project's
code, device, signature scheme, switch, lockout and DB row never affect another.

## Notes

- The wrong-guess counters live in the shared cache (Redis in production). If the cache is down the limiter fails open
  (the device signature and enrollment throttles still apply).
- Replay protection for signed requests also uses the shared cache (same behaviour as Vidow / Offline Drama).

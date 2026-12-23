# Settings, config and procedures for Web-APIs

> Copied from Web-APIs on 2026-12-23. Project ids, PRs, commits and file paths below refer to that repository unless stated otherwise.

Detail behind the short rules in `CLAUDE.md`. Read the section you need; nothing here changes the rules, it only holds the long form.

## 1. Env and settings
- `example.env` is a template with empty values until the server is decided (in Web-APIs it is the production env). `.env` is the git-ignored local copy. New projects'
  real values go in both. Service-account JSON files go in `secrets/` (git-ignored here, tracked in Web-APIs); never paste them or provider API keys
  into docs, chat or logs.
- A project block in `core/settings.py`: UPPERCASE attribute, env var that contains the full project id, `default=''` so a missing key gives
  a clean 500. The same block goes in `.env` and `example.env`.
- Provider key naming: `<ID>_<PROVIDER>_API_KEY` (for example `CI00518_GEMINI_API_KEY`), identical in `core/settings.py` (`env(...)`), `.env`,
  `example.env`, the docs and the API keys sheet. No mixed-case names like `Coin_Identifier_CI00518_Gemini`.
- **Fallback key logic, off by default.** Every endpoint that bills a dedicated provider key ships fallback logic to the shared key
  (`GEMINI_FALLBACK_API_KEY` for Gemini, via `generic_apis.gemini_fallback.gemini_request(..., allow_fallback=...)`; the shared
  `OPENAI_API_KEY` for OpenAI, as in `sesl00347_views._get_api_key`), controlled by `<ID>_ALLOW_<PROVIDER>_FALLBACK` (`env.bool`,
  **default `False`**, set to `False` in `.env` and `example.env`). Tests cover both states (off: the shared key is never used and a
  missing dedicated key is a clean 500; on: the fallback is used). The integration doc states the fallback exists and is off.
  Example: `LAT00456_ALLOW_GEMINI_FALLBACK` (`/ai/456/tts`).

## 2. Real secrets not shared yet: reuse test credentials (user rule, 2026-11-16)
When a new project's real secrets or identifiers are not available (provider key, Apple Bundle ID / Team ID, Play Integrity service
account, HMAC pair), do NOT stop at "empty vars, untested". Make everything work, prove it, then finish the task:
- **Provider key**: reuse an existing TEST key from `.env`. Gemini: `TESTING_ENDPOINT_GEMINI_API_KEY`; Kling: `TEST_KLING_API_KEY`
  (+ `TEST_KLING_HMAC_KEY_ID/SECRET`). Copy it by script into the new project's variable in **`.env` only** (never print it).
- **App identity / integrity**: reuse another project's values for the same platform (e.g. UAR00470's `com.universal.smart.remote.control` /
  `7KG9AM9S5N` for an iOS App Attest project) in `.env` only, so attest/assert, signing and the real provider call run end to end locally.
- `example.env` stays EMPTY for those values (the secret and the real Bundle/Team ID); the backend team puts the real credentials there.
  Never copy test values into `example.env`. Non-secret defaults (model, caps, TTLs, mode) are written as usual.
- Say in the reply which test values were used, that they are `.env` only, and that the real ones must be added to `example.env` before go-live.
- Run the real flow (local server, real provider call with the test key, signed requests, replay/limit checks) and the unit tests with
  mutation checks.

## 3. Running and testing
- Tests need a DB: `DATABASE_URL="sqlite:///:memory:" python manage.py test genora_proxy.test_<id>`. The whole `genora_proxy` package shows
  15 known pre-existing failures (`tests.py`, `test_kling_test_views.py`, `test_ai_face_aging.py`); don't blame new work.
- Redis is unreachable outside docker; the cache falls back to LocMem (slow DNS timeouts locally, harmless).
- All apps share one domain, `<DOMAIN>`. From scripts/curl the live server resets connections unless you send
  `User-Agent: okhttp/4.12.0`; that is not an outage.
- **Live check: Docker Compose, not `manage.py runserver`** (user rule, 2026-11-16): `docker compose -f docker-compose.yml up -d` (add
  `--build` after code or dependency changes, `--force-recreate` to pick up `.env` changes), `docker compose -f docker-compose.yml logs -f
  django` for the requests. Start Docker Desktop first if `docker info` fails. Stop with `docker compose -f docker-compose.yml down`.
  Never run `docker compose config` (it prints every key from `.env`).

## 4. Developer documents are suggestions, our plan is final
A spec uploaded by an app developer (Android or iOS) is **their suggestion**, not an order. Sequence:
1. **Read** it for what the app needs: endpoint count, providers and models, request/response contracts, error handling the app depends on,
   size and timeout limits.
2. **Plan** our own way: auth (Play Integrity / App Attest / HMAC), model allow-list, per-install quotas, timeouts, error envelope, docs.
   Compare with our standards and the closest existing module. Keep what is fine, change what is not, list every difference (for example
   HMAC proposed but we use Play Integrity) so the developer knows what the app must do differently.
3. **Tell the user** what they asked for and our plan, including where we deviate and why.
4. **Execute** only after the plan is settled.
The app-facing contract (response shapes, error types the app branches on) is a need, so keep it unless we agree a change; how we secure,
cap and build it is ours to decide.

## 5. New endpoint / project: clone vs fresh
If the request says "same as X", copy X's modules and rename (from the newest, most-hardened sibling: see lessons section 4). Otherwise
design from the requirement and pick the closest auth pattern:
- Google Play Integrity (attest -> bearer + per-request signature): `genora_proxy/afa00351_*` (with billing), `lat00456_*`, `sesl00347_*`.
- Apple App Attest: `genora_proxy/iap00467_*`.
- HMAC: the per-app clones of `SecuredProxyAPIView` (`core.utils.HMACAuthMixin`).
Always touch: `genora_proxy/<id>_*.py`, `genora_proxy/urls.py`, the `core/settings.py` block, `.env` and `example.env`.

## 6. Deliverables per change (detail)
- **Postman**: `C:\Users\miczon\Documents\postman\<Name>_<ID>.postman_collection.json`, template `AI_Face_Aging_AFA00351.postman_collection.json`
  (Production + Localhost folders, per-request signing scripts). Generate it with a script and run the scripts in Node against the real
  server code; escape `'\n'` correctly.
- **API doc**: `C:\Users\miczon\Documents\docs\<Name>_<ID>_API_Documentation.md` (iOS App Attest projects may use
  `<Name>_<ID>_iOS_AppAttest_Integration_Guide.md`), template `AI_Face_Aging_AFA00351_Integration_Guide.md` for Android and
  `AI_Tattoo_Maker_ATM00480_iOS_AppAttest_Integration_Guide.md` for iOS (self-contained, includes the Kotlin/Swift attest/signing code).
  Every doc must contain both, no exceptions:
  - **Certificate (TLS) pinning, mandatory.** The full contents of `CERT_PINNING_FOR_APP_DEVS.md` embedded **verbatim** as its own section.
    Never summarize, trim or re-word it, never write a second copy of the pins by hand. Add a one-line lead-in telling the app to use the
    pinned client for every backend call. After writing, check mechanically that the repo file's text appears unchanged in the doc. If
    pinning changes, update `CERT_PINNING_FOR_APP_DEVS.md` first, then regenerate the docs.
  - **Swagger link, mandatory: a complete link to THIS project's section, never the universal Swagger.** An "Interactive API reference
    (Swagger)" section with the full tag anchor: `https://<DOMAIN>/api/docs/#/<TAG>` (e.g. `#/ATM00480`); ReDoc:
    `https://<DOMAIN>/api/redoc/#tag/<TAG>`. A tag with spaces is URL-encoded (`#/AI%20Grammar%20Check%20-%20AGC00330`).
    Do not write the bare `/api/docs/` plus "filter by tag X". The raw schema (`/api/schema/`) is one document for all projects: if you
    mention it, label it "full schema, all projects" and list the project's paths. Also name the tag and list the endpoints in the text.
    The endpoints must already appear in `python manage.py spectacular` with that tag and the anchor must match exactly. The live server
    shows new endpoints only after deployment; after deployment open each link once and confirm it lands on the project's section.
  - Docs may include package name, cloud project number, HMAC key id/secret as agreed; never key files or provider API keys. Every status
    code/message/path comes from the code, not memory.

## 7. Universal sheet
One Google Sheet is the team's record of every endpoint, model and provider key across Web-APIs, PhotoArt and VideoDownloader:
https://docs.google.com/spreadsheets/d/13oncXcLWCjBHKSsiVUYhJ5uDo_9SDIJS_FeuPLadrxI/edit

Tabs (Project ID is the primary key; one row per project and endpoint):
- **All endpoints**: Project ID | Project Name | Codebase (Web-APIs, PhotoArt or VideoDownloader) | Platform (OpenAI, Gemini, Kling, Fotor, Fal,
  ElevenLabs, Hume AI, or Custom for no AI) | Endpoint (path only) | Method | Model(s) | Notes. Sorted by Project ID, then Endpoint.
  `UNASSIGNED` only when no project ID is known; tell the user instead of guessing one.
- **Gemini endpoints** and **OpenAI endpoints**: views of All endpoints. Never type into them; fix All endpoints instead.
- **API keys**: one row per provider key variable: Project ID | Project Name | Platform | Codebase | Env variable (name only) | Used by |
  Set in example.env | Notes. Names only. Column D holds real key values: never request a range that spans it.
- **Audit - ...** tabs: the October 2026 model-shutdown audit. Leave them unless asked.

Update the sheet (Google Sheets connector) whenever you: add, rename, move or remove an endpoint/route or change which project uses it;
change a model (write the model the code really uses, `client-supplied` when the app chooses it, `(per sheet)` only for a value you could
not confirm in code); add, rename or remove a provider key variable or change who uses it (fill in or clear "Set in example.env"); create
a project or assign an ID to an `UNASSIGNED` row.
How: edit the affected rows in All endpoints (keep sort order and column meanings), edit key rows in API keys, read the cells back with
`get_values`, and say in the reply which rows you changed. If the connector is not available, say so and give the exact rows to paste.

## 8. Promo / redeem code for a new project (standing playbook)
When the user says "implement promo / redeem / promotion api for <Name> - <ID>" (one or several projects), do all of this without asking
again. The shared engine is the app `redeem_codes` (read `redeem_codes/README.md`). One static, reusable code plus an ON/OFF switch per
project, Android Keystore device auth **only** (no Play Integrity, HMAC or bearer for these endpoints; docs must not mention another auth).
Reference implementation: AR00172 (docs, Postman, settings, tests, sheet rows). Per project the user gives only name + ID.

1. **Registry**: one `Project(id, slug, scheme, name)` line in `redeem_codes/projects.py`. Slug = lowercase letters+digits (`ar172`), scheme =
   4 chars ending in a digit (`ARC1`). The slug must not collide with an existing quota/cache namespace or URL (`ovc382`, `ci493`,
   `cape345` were taken, so use `omg382`, `coin493`, `cam345`); grep the repo for the slug first. URLs are generated:
   `/api/<slug>/{auth/challenge, auth/enroll, status, redeem}`.
2. **Settings + env**: a block per project in `core/settings.py` (copy the RDM00226 block) and the same block in `example.env` and `.env`:
   `<ID>_REDEEM_CODE`, `<ID>_REDEEM_ENABLED=True` (ON by default; the user turns it off), `_MAX_WRONG_ATTEMPTS`, `_MAX_WRONG_ATTEMPTS_PER_IP`,
   `_ATTEMPT_WINDOW_SECONDS`, `_DEVICE_AUTH`, `_ENROLL_CHALLENGE_RATE`, `_ENROLL_RATE`. Keep device attestation in monitor mode unless told
   otherwise.
3. **Code rule (hard)**: at most 5 characters, digits 2-9 only (never 0 or 1), a different random code per project (use `secrets`, check it
   is not used by another project). Enforced by the model, admin, `current_config()` and startup check `redeem_codes.E001`.
   **Never write a code in chat, docs, Postman descriptions, tests or the universal sheet.** It goes only in `.env`/`example.env`, the
   Postman `redeem_code` variable and the "Promotion codes by project" sheet.
4. **Migration**: `python manage.py makemigrations redeem_codes -n add_<id>`. Commit nothing.
5. **Tests**: `DATABASE_URL="sqlite:///:memory:" python manage.py test redeem_codes` must pass (the suite loops over the registry). Also
   `python manage.py check` and `python manage.py spectacular` (tag `<ID>` must appear with the 4 paths).
6. **Doc** `C:\Users\miczon\Documents\docs\<Name>_<ID>_Redeem_API_Documentation.md` (never overwrite an existing doc: use the `_Redeem` name).
   Copy `AC_Remote_Control_For_Android_AR00172_Redeem_API_Documentation.md`. Contents: base URL, endpoint table with **auth/challenge and
   auth/enroll at the top**, `redeem` request/response/errors, the code rule, Keystore signing (canonical string, headers) with Kotlin code,
   the full `CERT_PINNING_FOR_APP_DEVS.md` verbatim (compare mechanically), and the project Swagger link
   `https://<DOMAIN>/api/docs/#/<ID>`. **Leave `/status` out of the docs.** The doc says the code is given
   separately, never the code itself.
7. **Postman** `C:\Users\miczon\Documents\postman\<Name>_<ID>[_Redeem].postman_collection.json`, titled "(Redeem code)" when an original
   exists (never overwrite). Copy the AR00172 one; `redeem_code` variable pre-filled; Production + Localhost. Run its scripts in Node
   against the real server (9 checks must pass).
8. **Live check in Docker** (see section 3): rebuild with `--build --force-recreate django`, then verify: unsigned call -> 401; enroll +
   redeem with the project's own code -> 200 `{"redeemed": true}`; another project's code -> 400 `invalid_code`; `showmigrations
   redeem_codes` shows the new migration applied. Report what was and was not tested (no real device).
9. **Universal sheet** (tab "All endpoints", sheetId 10): 4 rows per project (auth/challenge, auth/enroll, status, redeem; Platform
   `Custom`; Notes "POST/GET, keystore-signed (<SCHEME>) ..."), sorted by Project ID then Endpoint. Insert rows with `insert_dimension`
   (inheritFromBefore true), bottom-up when adding several projects, use the sheet's own project name if the ID exists, read back with
   `get_values` and fix misplaced rows. This sheet update is part of the playbook only (see the memory note "hands off the universal sheet").
10. **Promo codes sheet** "Promotion codes by project" (Drive id `11e7QneajUUO478Ujmm05-t2-rAkSECDeNbkr-wvECI0`, private): A Project ID,
    B Project name, C Promotion code (text), sorted by Project ID. One row per new project, grow the grid if full, read back. Do not share
    it unless the user names the recipients.
11. **Memory + changelog**: add the project to `redeem_codes/CHANGELOG.md` (new minor version) and the memory note
    `project_rdm00461_redeem_code.md`. No git commits, pushes or branches.
12. **Reply (short)**: result first; per project the path `/api/<slug>/`, scheme, switch ON, test counts, Docker result, doc + Postman file
    names, sheet rows touched. Say what the user must do: deploy, run `migrate`, give each app team its code (not shown in chat), later
    turn on attestation enforcement. Never repeat the codes.

Helper scripts used so far lived in a temporary scratchpad and may be gone; redo the steps by hand with the AR00172 files as the template.
Open limit: 8 digits ^ 5 = 32,768 possible codes, so the wrong-guess lockouts (5 per device and 30 per IP per hour) and device attestation
are the real protection; recommend enforcing attestation before go-live.


## 9. Default per-install daily caps for new endpoints (owner decision, 2026-12-09)
Source: the PR #184 review (AVG00496) by the owner; the user agreed and asked for it to be the universal default for upcoming endpoints.

| Route kind | Normal device | Limited tier (basic-integrity / failed device quality) | Promo tier (reviewer / tester code), where the project has one |
|---|---|---|---|
| **Image** generation or editing | **120 per day** | **100 per day** | **70 per day** |

How to apply to a new project:
- Settings names `<ID>_DAILY_IMAGE_LIMIT`, `<ID>_LIMITED_DAILY_IMAGE_LIMIT`, `<ID>_PROMO_DAILY_IMAGE_LIMIT` (promo only if the project has a promo
  tier). Put the same numbers as the `env.int(..., default=...)` defaults in `core/settings.py` AND in `example.env` / `.env`, so a missing env
  value gives the same cap. Reserve before the paid call, release on failure, 429 past the cap (see `lessons.md` section 5).
- A project that needs different numbers gets them from the owner, not from a guess. Say in the reply which numbers you used and why.

What this does NOT decide:
- **Video, audio and text/other routes:** no universal number yet. Existing examples: VCH00236 chat 150 / 40, SESL00347 `/speech/gemini` 100 / 25,
  AVG00496 video 20 / 2 / 10. Ask the owner.
- **Global (all installs) caps:** per project (AVG00496 images 3000 per day). Ask.
- **The shared-key fallback:** stays **OFF by default** (`<ID>_ALLOW_<PROVIDER>_FALLBACK=False`). AVG00496 has `True` as an explicit owner exception
  because a dedicated `GEMINI_FALLBACK_API_KEY` exists; that is not a general rule.
- **Existing projects** keep their current numbers unless the owner changes them (AVG00496 images were set to 120 / 100 / 70 in its `example.env`;
  its code defaults in `settings.py` are still 50 / 5 / 25).

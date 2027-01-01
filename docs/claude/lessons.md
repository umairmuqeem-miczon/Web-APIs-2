# Lessons: mistakes the user or reviewers pointed out

> Copied from Web-APIs on 2026-12-23. Project ids, PRs, commits and file paths below refer to that repository unless stated otherwise.

Read the matching section before: cloning a module, any secret handling, any commit or push step, widening scope, or calling a project done.
Rule for new entries: when the user points out a mistake, add it here in the same turn (what happened, the rule that prevents it), before
doing anything else, and mirror a general rule into `~/.claude/CLAUDE.md`. A mistake mentioned once must never need mentioning twice.

## 1. Secrets printed into tool output (happened 6 times)
- 2026-10-29 (self-reported): `docker compose config` expands `env_file` and prints every key in `.env`; earlier, grepping `example.env` and
  reading the API keys sheet column D.
  Rule: never run a command that can print secret values (`docker compose config`, `cat`/`grep` of `.env` / `example.env` / `secrets/*`,
  `printenv`, `Read` of a service-account JSON). Check a variable with `grep -c NAME file` or `grep -o '^NAME=' file`. When a secret is shown
  to you anyway (a file the user attaches), use it only through code, never echo it, and tell the user it is exposed.
- 2026-10-29 (self-reported): a `sed` mask keyed on `KEY|SECRET|TOKEN` in the variable name let two key lines through.
  Rule: a name-based mask is not a mask. Never print lines of `.env` / `example.env` or a diff of them; list names only
  (`grep -o '^[A-Za-z0-9_]*=' file`).
- 2026-11-04 (self-reported): `Read` of `core/settings.py` lines 284-291 printed a hard-coded `sk-proj-...` default of `OPENAI_REALTIME_API_KEY`.
  Rule: settings files can hold key defaults. To see which env var a setting reads, use `grep -o "^NAME = env('[^']*'"` (stops before the
  default); never `Read` a settings range that has a key setting in it.
- 2026-11-05 (self-reported, GAC00436): said "I will not read column D" of the universal sheet's **API keys** tab, then read `API keys!A1:H2`
  (column D = real key values); a `Read` of `settings.py` lines 284-292 printed a key default again.
  Rule: on the API keys tab never request a range that spans column D. Header row: `A1:C1` and `E1:H1`; data: `A2:C400` and `E2:H400` as
  separate ranges. Never `Read`/`sed -n` lines around an `env(...)` call whose default looks like `sk-...` or a token.
- 2026-11-06 (self-reported, DM00476): `Grep` on `.env` / `example.env` with `-B 2` printed the Gemini key line just above the one wanted.
  Rule: never use `-A`/`-B`/`-C`, `head`, `tail` or `sed -n` on `.env` / `example.env`. Read a setting with an exact-name grep (`^NAME=.*`)
  for non-secret names only; take comments with `grep -n '^#'` as a separate call that never matches key lines.
- 2026-12-17 (self-reported, LFT00258): `git grep -n "LFT00258" origin/main -- example.env ...` printed the content of the matching line, which was
  the legacy `New_Live_Flight_Tracker_LFT00258_OpenAI` key assignment, so a real `sk-proj-...` key value went into the session output.
  Rule: a search over `example.env` / `.env` may only use `-c` (count), `-l` (file names) or `-o` with a pattern that stops at the `=` (names
  only). Any search by project id across several files must exclude the env files (`':!example.env' ':!.env'`) or use `-l`. Check the
  env side separately with `grep -c '^NAME='`. The exposed key must be rotated by the owner.
- 2026-12-23 (self-reported, Web-Apis2 skeleton): `cat` of the helper script `gen_ws_header.py` in Web-APIs printed a hard-coded HMAC secret, and the settings
  file was read through a name-based mask.
  Rule: scripts can hold hard-coded secrets too. Before printing any helper script, check it with `grep -lE "(SECRET|KEY|TOKEN) *= *['\"]"` and
  read only its other lines.

## 2. Git and process
- **Committed without being asked** (2026-10-29, PR #136 review fixes). A spawned-session prompt said "commit"; the user's rule says never.
  Rule: see the Git section of `CLAUDE.md`. Do the fix, run the tests, report the files changed, stop. Never `git add` / `git commit`.
- **Implemented while the user was still planning** ("don't implement yet, we are currently just planning"). Rule: when the user says plan,
  discuss or "tell me", answer and stop; build only after an explicit go-ahead.
  Repeated 2026-11-05 (synopsis in season list): the plan-mode exit tool reported "exited plan mode" after the user had rejected it, and I
  started editing tests. Rule: an ExitPlanMode result is not approval when the user rejected or interrupted it. Wait for the user's own
  words ("go", "implement", "yes") before any Edit or test run. In plan mode keep answers short and end with the plan.
- **Added a QA report .md to a PR** (reviewer, 2026-11-10, `vod_live_streaming/qa/QA-per-app-visibility.md`). A generated report file per
  change makes the repo bulky. Rule: in this repo do NOT add `qa/QA-*.md` (or similar per-change report files). Put test results in the
  chat reply; keep only CHANGELOG/README updates the project already has. This overrides the global "qa/QA-<version>.md" habit here.

## 3. Scope
- **Widened a request** (the HQ Video on/off switch was applied to the websocket route as well; the user meant only `POST /api/hq-vid-sum/`).
  Rule: do the narrowest reading of "this endpoint"; if the scope is ambiguous, ask one short question first.
- **"Secure this endpoint" was answered with a NEW endpoint** (SU00196, 2026-11-02). The user asked to put Play Integrity on the existing
  `POST /ai/vision/image/<model>`; I also added `POST /ai/196/vision/image`. Rule: "secure / protect / add auth to endpoint X" means change X
  in place, same path, same contract. A new path only when the user says so. The only new route Play Integrity itself needs is the
  `/ai/<id>/attest` bootstrap, and I must say so explicitly. If something seems to need a new route, answer and ask first.
- **ADST00380 shipped a minimum-app-version check** (`ADST00380_MIN_APP_VERSION`, 426 `UPGRADE_REQUIRED`) that no other app has; it came from
  the developer's contract. Rule: never add a feature, setting, header check or error code that no existing app in this repo has. List what
  the sibling does and what you would add, and wait for a yes. When told to remove one thing, remove only that thing (the user had to ask
  for the per-minute limits, global cap, kill switch and replay cache to be put back after an over-wide cleanup).
- **Invented validation limits (ARH00491, 2026-12-07).** Asked to add "proper data validation", I picked my own numbers (1 MB body,
  100 messages, 100000 characters, 16384 reply tokens, 64 KB attest body, 16384-char integrity token) and only asked afterwards. Rule:
  every limit (quota, size, count, length, token cap) comes from the existing setup: copy the value the closest sibling route already
  enforces and name the file and constant it came from. If no sibling has that limit, do not invent one: list it as a proposal and wait
  for a yes.
- **Reported problems unrelated to the task (AVC00469, 2026-12-11).** The hand-off of a finished task listed issues found in other
  projects (OVC00382 sheet rows, AG00517 Swagger, other modules' test failures); the user said not to show problems unrelated to the task.
  Rule: the reply about a task covers only that task. Do not list problems in other projects or pre-existing failures elsewhere; if one
  blocks or changes the task, say only how it affects the task.
- **Read a "clone of X" request too narrowly (CTE00296, 2026-11-17).** The developer asked for "a clone of the Kling API ... similar to Android Camshot (CAPE00345)"; I built only the two Kling routes, while the user meant a clone of the Camshot project. Rule: when a request names an existing project as the source ("clone of X", "same as X"), list every route of X (urls.py + sheet rows) in the plan and confirm which ones are in scope before building; never silently reduce the scope to one provider.

## 4. Cloning and hardening
- **Hardening fixes were not carried into a clone** (SCS00494, 2026-10-30). The Play Integrity module was cloned from CI00493, an older
  sibling; the token-refresh timeout already written for ICM00474 (`_TOKEN_REFRESH_TIMEOUT = (5, 10)` plus a bounded `GoogleAuthRequest`
  subclass, because `Credentials.refresh()` otherwise waits google-auth's 120 s default while holding `_credentials_lock`) was missing.
  Rules:
  - Clone from the **newest, most-hardened** sibling. Before cloning run `git log --all --oneline -- genora_proxy/*_play_integrity.py` and
    grep every branch and sibling for fixes (`_TOKEN_REFRESH_TIMEOUT`, `_BoundedGoogleAuthRequest`, `GOOGLE_TOKEN_TIMEOUT`, body caps, depth
    limits, refunds). Every fix that exists anywhere for the same code path goes into the new module and gets a test.
  - Every outbound call has an explicit timeout: `requests.*(timeout=...)` and `_credentials.refresh(_BoundedGoogleAuthRequest())`, never a
    bare `GoogleAuthRequest()`. Grep the new files for `refresh(` and `requests.` before saying done.
  - A clone is done only when its diff against the source shows renames plus justified changes, and the risk checklist (section 5, item 4)
    was run.
  - Known leftovers, same unbounded refresh, not yet fixed: `ci00493`, `lat00456`, `afa00351`, `bg00425`, `fca00446`, `sesl00347`,
    `acd00308`, `acd00451`, `atm00421`, `ovc00382`, `cape00345`, `fs00423` `*_play_integrity.py` and the billing views. Tell the user when
    you touch one; fix with the same helper when asked.
- **LFT00258 was cloned from a sibling that predates the "failing device gets a reduced allowance" pattern** (2026-12-17). I cloned
  ADR00328 (first committed 2026-11-20) and ARB00304 and checked them for timeouts and refunds, but never looked at what `main` gained
  after them: the floor tier (small daily quota for devices that fail Play Integrity, per-IP cap on new failing devices, promo grant
  with the same quota, `429 floor_ip_cap` instead of a device 403) was added on 2026-11-30 (`1dde274`, Genora 326) and 2026-12-04
  (`cbcf94a`, ACD00308), then copied to AVG00496, ARH00491 and PR00125. `adr00328_*`, `arb00304_*`, `ftu00482_*` and `ti00319_*` have none
  of it. Rule: "newest sibling" means newest by **commit date of its attest/Play Integrity code**, not by project id. Before cloning run
  `git log --since=<sibling's first commit> --format='%h %ad %s' -- genora_proxy/*_attest_views.py genora_proxy/*_promo.py` and list every
  behavior added since; ask the user which of them the new project gets. Clone from ACD00308 (or the newest promo module), not ADR00328.
- **Test classes go above the decorator, not between it and its class.** Inserting a class before `class X` put it between
  `@override_settings(...)` and `X`, moving the override to the wrong class. Insert new test classes above the decorator line(s) of the
  class that follows, and rerun the whole file after any insertion.
- **example.env carried a truncated project ID** (SLE00471 block): env var names (`Speak_Learn_English_SLE00_OpenAI`, `SLE00_ALLOW_*`,
  `SLE00_STT_MODEL`) and comments (`/ai//completions`) said `SLE00`, so production never read the keys settings.py expects.
  Rule: `example.env` is the production env. After touching a block, check every variable name matches the `env(...)` name in
  `core/settings.py` exactly and that no path or id is cut off (grep for `/ai//` and for ids shorter than the registry id). Never leave
  `<ID>_ALLOW_*_FALLBACK=True` in a block whose comment says OFF.
- **Settings defined, env lines missing (AVG00496, 2026-12-11).** `AVG00496_KLING_API_KEY` and `AVG00496_ALLOW_KLING_FALLBACK` were in
  `core/settings.py` and read by `avg00496_kling_views.py` and its tests, but not in `.env` or `example.env`. The tests pass because they
  override the settings, so nothing failed; in production the Kling routes would have returned a 500 for a key nobody knew to set.
  Rule: every `env('NAME')` line in a project's settings block has a same-name line in BOTH `.env` and `example.env` in the same change
  (key empty in `example.env`, test value in `.env` only, `<ID>_ALLOW_*_FALLBACK=False` in both). Before saying done, run a check that lists
  the block's `env(...)` names and counts each in both files (`grep -c '^NAME='`); a missing name is a defect. Check by name only.

## 5. Review PR #117 (ACD00451): a clone that "worked" had 131 green tests and three real defects
Check this list before calling any new project done.
1. **Never delete a cost control while cloning.** `acd00451_auth.py` was cloned from OVC00382 and its per-install quota block was removed
   because it was Inworld-specific; the paid Gemini routes became unlimited per attested install. Rule: every route that bills a provider
   key gets `reserve_<id>_usage` before the upstream call and `release_<id>_usage` on non-2xx / timeout / exception
   (`genora_proxy/acd00451_auth.py`, built on `v2_quota.reserve_v2_usage`). Per-route bucket (namespace `<id>:<kind>`), per-tier caps in
   settings (`<ID>_DAILY_<KIND>_LIMIT`, `<ID>_LIMITED_DAILY_<KIND>_LIMIT`), 429 past the cap, reserve only after the request validated, the
   video/long route gets the lowest cap.
2. **A credit wallet is not a cost backstop.** `/credits/consume` is called by the app itself; a client that skips it still calls Gemini.
   Server-side per-install quotas are the only real cap.
3. **One bad item must not fail a batch.** `/sync` prefetched every pack before the lock, so one bad `productId` raised `PurchaseInvalid` and
   aborted subscription grants too. Skip receipts the client got wrong, log them, return them in `rejectedPurchases`; keep transient
   Play/server errors fatal so the app retries. Any "idempotent / safe to repeat" endpoint needs a test with one bad item next to good ones.
4. **Compare against the checklist of *risks*, not only the structure.** Before handing over a clone, list per route: who pays, what caps it,
   what a hostile or buggy client can do, and what one failing input does to its neighbours. Run that list against the source app's auth
   module line by line and justify every removed line in the summary.
5. **Test the unhappy mix, not only each case alone.** Add the mixed case (a bad pack beside a valid subscription) whenever you restructure
   a loop into phases.
6. **Do not park known gaps as "open items" waiting for approval.** If a gap is in the work you were asked to deliver (quota, limits, input
   handling), fix it in the same change and say so.
7. **Never mock the very thing that breaks in production.** ACD00451 `/credits/*` rejected every valid Firebase token on the live server
   (INVALID_TOKEN) while 146 tests were green: the tests mocked `firebase_admin`, and the real SDK loads Application Default Credentials on
   first use even for verify-only. Fixed by verifying with google-auth only (public securetoken certs, aud, iss, exp; no credentials).
   Rule: an auth/verification path needs one test that runs the real library on a really signed input (see `FirebaseVerificationTests`:
   RS256 token + generated cert, only the cert download stubbed) and a live check with a real token before saying it works.

Fix report: per-route daily quota on text-analyze / rewrite / analyze / video-analyze with refund on failure, 429 documented in Swagger;
`/sync` isolates invalid pack receipts (`rejectedPurchases`, additive); new settings `ACD00451_DAILY_*` and `ACD00451_LIMITED_DAILY_*`;
tests `DailyQuotaTests`, `VideoQuotaTests`, `SyncIsolatesBadPacksTests`; Firebase verification rewritten without firebase_admin
(`acd00451_credits_auth.py`). Still open: clean 413 (drain) for oversized video uploads sent without a valid bearer.

## 6. Design (added 2026-11-23, AMG00495)
- **AMG00495 Photo Sings stored the user photo in the Space and needed a scheduled cleanup command; this repo has no scheduler (no Celery, no cron, no scheduler service) and the user does not allow new processes or server resources.** I called the cleanup "a deploy task" instead of designing it out. Rule: before building, check that the design runs on the infrastructure that exists. If it needs a scheduler, a worker or another process, say so first and choose a design without one (do not store temporary data that needs sweeping; use provider-side expiry or none). Never park "needs a scheduler" as an open item.
  (Web-Apis2: the user asked for Celery on 2026-12-23, for VDM00138, so a worker and a beat service exist here. Ask before adding more.)
- **Web-APIs is the reference for settings here too (user, 2026-12-24).** Keys, package names, Play Integrity values and promo settings come
  through the `cfg()` store as there. VDM00138 had drifted: `GENORA_TRUSTED_PROXY_COUNT=0` in `example.env` (Web-APIs: 1), no `Retry-After` on
  the 429s of the music routes, and `int(cfg(...))` instead of a safe `cfg_int` (PR00125), so one bad pushed number broke every login.
  Rule: after cloning, compare the env values, response headers and `cfg` helpers with Web-APIs. Before proposing a change to shared code or
  settings, check whether Web-APIs has the same problem and fix it the way it does there, or in both.

- **The lyrics match ranked the time above the artist (VDM00138, app developer, 2027-01-01).** "Perfect" by Ed Sheeran with a length that fitted no
  record of that artist returned another artist's song. QA had already shown the gap and it stayed parked as "not covered by the requirement". Rule: when a match
  has several signals, test every combination (also "artist right, time wrong") with real data, settle the open ones before release, and
  tell the client how sure the match is.
- **A timeout was there and a call could still run far past it (VDM00138, review of PR #2, 2027-01-01).** `requests` applies `timeout=` to each wait,
  and the total was checked only after 256 KB: a 2 s limit held a request for 19.5 s. Lyrics were asked from the provider on every request, and the
  saved-answers table, switched on by default, had a maximum but nothing that emptied it. Rule: a limit covers the whole call (one deadline
  for connecting, waiting and reading), proven with a real slow server and not a mock; every saved table ships with what empties it; a
  provider that is failing is paused, not waited for by every user.

## 7. Async context (added 2026-12-18, realtime consumers cfg migration)
- **Migrated the realtime websocket consumers' key resolution to `cfg()` (live secret store, a synchronous DB read) inside
  `resolve_api_key()` — a sync method called from `AsyncWebsocketConsumer.connect()`. Django raised `SynchronousOnlyOperation`
  on every realtime connection; cfg's own try/except masked it as a "settings fallback", so it appeared to work but never read
  the store and logged a full traceback on each connect.** Rule: before adding a `cfg()` / ORM / any DB call to code reached from
  an async consumer (Channels `AsyncWebsocketConsumer`) or an async view, trace the call chain for `async def`. Run the sync call in
  a thread — `await database_sync_to_async(...)()` (channels.db) or `sync_to_async` — never call it directly in the async path. A
  cfg() fallback that logs a `SynchronousOnlyOperation` traceback is a bug, not a graceful degrade; grep the running logs for
  `SynchronousOnlyOperation` after any store-read migration that touches websocket/async code.

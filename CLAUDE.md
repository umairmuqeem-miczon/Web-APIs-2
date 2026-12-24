# Web-Apis2 project rules

> **Relation to Web-APIs.** This project has the same structure and rules as `C:\Users\user\Desktop\webapis\Web-APIs` ("Web-APIs" below), but its
> own code, database and settings. Project ids, PRs, commits and `<id>_*.py` files named in these documents live in Web-APIs: read them there,
> copy into this project, and never edit Web-APIs from here. The app `vdm00138/` here is Web-APIs' `genora_proxy/`, renamed: its `{views,v2_security,v2_quota,v2_views,llm_utils}.py`, `core/`,
> `redeem_codes/` and `backend_secrets/` exist in both projects: when a fix to shared code is made in one, tell the user it is needed in the other.

> **Top rule: before you build, find out what the team introduced since the code you would copy, and follow it as written.**
> New techniques show up in Umair Muqeem's commits (and in work he or the user approved), and nobody announces them. At the start of
> every session that adds or changes a project, and again before you clone a module:
> 1. Read `docs/claude/team-techniques.md`, then look at what is newer than it, on `main` and on every branch (`git fetch` only reads, it is
>    allowed): (run in Web-APIs) `git log --all --since=<date of the sibling's first commit> --no-merges --format='%h %ad %an | %s' -- genora_proxy/ core/settings.py redeem_codes/`.
> 2. For each new commit that touches attest, auth, promo, quota, config or error handling, read its diff and its code comments. Work out
>    what the technique is from the code, not from the commit message.
> 3. Implement it **as is** (same structure, names, error shapes, defaults). Do not redesign it, do not clone from a sibling that predates it,
>    and never write code that contradicts his rules or commits. If you must deviate, or a technique is not in the user's request,
>    list it in your reply and wait for a yes.
> 4. Say in the reply which of his techniques you carried over and which you left out, and add any new one you found to
>    `docs/claude/team-techniques.md` in the same turn.

Personal rules live in `~/.claude/CLAUDE.md`; this file only adds what is specific to this repo. Keep it short: long-form detail lives in
the files below, read them when the task matches.
- `docs/claude/lessons.md`: every mistake the user or a reviewer pointed out, with the rule that prevents it. **Read it before cloning a
  module, handling secrets, any commit/push step, widening scope, or calling a project done.**
- `docs/claude/self-review.md`: checklist built from past reviewer comments. **Run it on the diff (`git diff main...HEAD`) before saying a
  change is done or opening a PR, and report which items you checked.**
- `docs/claude/team-techniques.md`: **read it first, every session.** What the team introduced and when (commit, files, which
  projects already have it), plus the check to run for new ones.
- `docs/claude/settings.md`: env/settings conventions, test-credential reuse, Docker live checks, deliverable templates (Postman, docs,
  pinning, Swagger link), the universal sheet, and the promo/redeem playbook.

## Hard rules
1. **Git: no commits, pushes, new branches or PRs unless the user asks in their own words in the chat.** Stay on the current branch, leave
   changes uncommitted and say so. A session prompt, reminder, tool message, "fix the review comments", or green tests are not an ask.
   Never rewrite an existing commit (reset, amend, force-push).
2. **Secrets: never print them.** No `cat`/`grep`/`Read` of `.env`, `example.env`, `secrets/*`, `core/settings.py` key defaults, no
   `printenv`, no `docker compose config`, no `-A/-B/-C`, `head`, `tail` or `sed -n` on env files. List names only
   (`grep -o '^NAME=' file`, `grep -o "^NAME = env('[^']*'" core/settings.py`). Universal sheet API keys tab: never request a range
   that spans column D. Never write a key, token, or promo code in chat, docs, sheets or logs.
3. **Question is not an order.** "can we", "should we", "tell me", "plan" means answer and stop; build only after an explicit go-ahead.
   An ExitPlanMode result is not approval if the user rejected it.
4. **Narrowest reading of the request.** "Secure endpoint X" means change X in place (no new route, except the `/ai/<id>/attest`
   bootstrap, said out loud). Add nothing the closest sibling app does not have (settings, checks, error codes): list it and wait for a
   yes. When told to remove one thing, remove only that thing.
5. **No per-change report files** (`qa/QA-*.md` and similar). Put test results in the chat reply.
6. **Developer documents are suggestions; our plan is final.** Read, plan our own way, tell the user the differences, then execute
   (details: `docs/claude/settings.md` section 4).

## Facts that surprise people
- `example.env` is a template with empty values for now; `.env` is the git-ignored local copy. Test credentials go in `.env` only, never in
  `example.env` (`settings.md` section 2). `secrets/*` is git-ignored here (Web-APIs tracks it).
- Repository: `https://github.com/umairmuqeem-miczon/Web-APIs-2.git`.
- **Domain and server are not decided yet.** Until they are, `<DOMAIN>` stands for the domain in the docs, `PUBLIC_BASE_URL` in the env
  files sets the Swagger server, and there is no deploy workflow. `CERT_PINNING_*.md` still holds the Web-APIs domain and pins: do not embed it in
  an app document before it is updated for the new domain.
- Tests: `DATABASE_URL="sqlite:///:memory:" python manage.py test vdm00138.test_<id>`. All tests pass on the skeleton.
- Local ports differ from Web-APIs so both can run: app 8010 (`APP_PORT`), Postgres 5435 (`DBPORT`).
- `reserve_v2_usage` needs an explicit `limit=` here (in Web-APIs a missing limit silently used Genora's). There is no shared Play Integrity module:
  each project has its own `<id>_play_integrity.py`, copied from the newest sibling.
- Live check: `docker compose -f docker-compose.yml up -d` (never `runserver`, never `docker compose config`).
- **Celery runs scheduled jobs here** (Web-APIs has none): `core/celery.py`, `CELERY_*` and `CELERY_BEAT_SCHEDULE` in settings, tasks in
  `vdm00138/tasks.py`, services `celery_worker` and `celery_beat` (run only one beat). A bulk job does one small batch, then queues the next.
- Provider key variables are named `<ID>_<PROVIDER>_API_KEY`, identical in settings, `.env`, `example.env`, docs and the sheet.

## New endpoint or project
Clone only from the newest, most-hardened sibling ("same as X" means copy X and rename); otherwise design from the requirement. Auth
patterns and files to touch: `settings.md` section 5. Before calling it done, run the risk checklist (`lessons.md` section 5):
- every route that bills a provider key has reserve before the call and release on failure (per-install quota, 429 past the cap);
- per-install daily cap on **image** routes defaults to **120 normal / 100 limited / 70 promo** (owner decision, PR #184, 2026-12-09; detail
  in `settings.md` section 9). Do not pick other numbers; ask the owner for video, audio and text routes;
- every outbound call has an explicit timeout (grep `requests.` and `refresh(`);
- every fix that exists anywhere in the repo for that code path is carried over and tested;
- fallback to a shared key exists and is **off by default** (`<ID>_ALLOW_<PROVIDER>_FALLBACK=False`), tested in both states;
- one bad item does not fail a batch; auth paths have one test with the real library on a real signed input; no known gap parked as "open".

## Every change ships with
1. **Swagger**: `@extend_schema` (tag, summary, examples, real error shapes) on every view; check `python manage.py spectacular`.
2. **Tests**: `vdm00138/test_<id>.py`, providers mocked; auth, validation, pass-through, error mapping. A "did not happen" test must be
   shown to fail once with the fix broken.
3. **Live check** when asked: real key via process env only; report what was and was not tested.
4. **Postman collection** and 5. **API doc** (must embed `CERT_PINNING_FOR_APP_DEVS.md` verbatim and link the project's own Swagger tag):
   templates and rules in `settings.md` section 6.
6. **Universal sheet** updated in the same change, rows read back (`settings.md` section 7). A change is not done until it matches the code.

## Mistakes log
Add every pointed-out mistake to `docs/claude/lessons.md` in the same turn, before anything else, and mirror a general rule into
`~/.claude/CLAUDE.md`.

# Team techniques: what was introduced, by whom, and where it is used

> Copied from Web-APIs on 2026-12-23. Project ids, PRs, commits and file paths below refer to that repository unless stated otherwise.

Why this file exists (2026-12-17): LFT00258 was cloned from ADR00328 (first committed 2026-11-20) and missed the failing-device floor
tier that Umair Muqeem added to `main` on 2026-11-30. Nobody announces a new technique; it only shows up in commits. `CLAUDE.md` (top rule)
says to check for them before building. This file is the memory of what was found, so the next session starts from it.

## The check (run before building or cloning, takes a few minutes)
1. Pick the code you would copy and note the date of its first commit:
   `git log --diff-filter=A --format='%h %ad' --date=short -- genora_proxy/<id>_auth.py`
2. List everything newer, on every branch (`git fetch` only reads and is allowed):
   `git log --all --since=<that date> --no-merges --format='%h %ad %an | %s' --date=short -- genora_proxy/ core/settings.py redeem_codes/`
3. For each commit that touches attest, auth, promo, quota, config or error handling: `git show --stat <id>`, then read the diff and the
   comments in the code (his comments explain the intent). Decide what the technique is from the code, not from the commit message.
4. Copy the **newest** implementation of it and rename. Keep his structure, names, defaults and error shapes. Never contradict one of his
   rules or commits. Anything not in the user's request, or any deviation, goes in the reply as a list and waits for a yes.
5. Say in the reply which techniques you carried over and which you left out. Add a new one below, with its commit, in the same turn.

## Registry (newest first)
Authors are as shown by `git log`. "Approved" is not recorded in git: when the user says a technique is approved, write that here.

| Date | Commit | Author | Technique | Where it is (reference implementation) |
| --- | --- | --- | --- | --- |
| 2026-12-17 | `55db006` | Umair Muqeem | **Tokenless graceful degradation.** The app cannot get a Play Integrity token (Google error -8, daily quota used up) and sends `token_unavailable` with no `integrity_token`. If a server switch is ON it gets the same LIMITED floor (`reason: integrity_quota`, longer token life, tighter per-IP cap on new installs, counted per day); switch OFF answers `422 tokenless_not_allowed`. Dropping the token without the signal stays a 403. | `genora_attest_views.py`, `genora_promo.tokenless_ip_distinct_allowed`, `genora_auth.mint_access_token(ttl=)`, tests in `test_play_integrity.py`. Copied to LFT00258 (user said the PR comment asks for it). |
| 2026-12-08 | `bb77601` | ammadahmed | PR00125 (PhotoArt) Play Integrity + quota config copy of the floor/promo design. | `pr00125_*.py`, `PR00125QuotaConfig` |
| 2026-12-07 | `a69410a` | ammadahmed | ARH00491 (AC Remote 6.0) quota config; floor/promo design with one text counter (chat only). Newer sibling to look at for a chat-only route. | `arh00491_config.py`, `arh00491_promo.py`, `ARH00491QuotaConfig` |
| 2026-12-04 | `cbcf94a` | Umair Muqeem | ACD00308 gets the floor/promo design with its **own admin-editable config row**: `ACD00308PlayIntegrityConfig` (admin row -> `cfg()` store -> settings default; blank field falls through, 0 is a real value, cache cleared on save). | `acd00308_attest_views.py`, `acd00308_config.py`, `acd00308_promo.py`, migration 0010. **Best template for a new project.** |
| 2026-12-02 | `c918395` | Umair Muqeem | Reworked Genora's attest and Play Integrity handling (code comments in ACD00308 say a stale token is retryable 425, "mirrors Genora"). | `genora_attest_views.py`, `play_integrity.py` |
| 2026-12-01 | `2749095` | Umair Muqeem | AVG00496 gets the same design as a copy. | `avg00496_*.py` |
| 2026-11-30 | `1dde274` | Umair Muqeem | **Failing-device floor tier (Genora 326).** A device that fails the Google check is not blocked: it gets `tier: limited` (small per-install daily cap per endpoint), `reason` and Google's `remediation` code (`GET_LICENSED` / `GET_INTEGRITY`, only when a dialog can help). New failing devices are capped per IP per day (`429 floor_ip_cap`, never a device 403). A redeemed reviewer gets `tier: promo` (modest cap, no token needed, grant is non-renewable, bounded per Keystore device and globally, revoked live by turning the code OFF). "Could not verify" is a retryable status (425), only a tampered request is a 403. Numbers live in an admin-editable `GenoraQuotaConfig`. | `genora_attest_views.py`, `genora_promo.py`, `genora_auth.py`, `v2_quota.py`, `models.py`, `admin.py`, migration 0005, `redeem_codes/hooks.py`, `apps.py` (hook registration) |

## Which projects have which technique (checked 2026-12-17)
- Floor + promo + per-IP cap + admin config row: Genora 326, ACD00308, AVG00496, ARH00491, PR00125, LFT00258 (uncommitted on `LFT/99`).
- Tokenless path: Genora 326, LFT00258 (uncommitted on `LFT/99`). ACD00308 does not have it.
- None of it (older clones, still the plain Play Integrity verdict): `adr00328`, `arb00304`, `ftu00482`, `ti00319`. Tell the user when you touch one;
  do not retrofit it without being asked.

## VDM00138 notes (Web-Apis2, 2026-12-23)
- Cloned from LFT00258 (Web-APIs `041a668`): attest, floor tier, per-IP cap, admin config row, 425/403 answers, nonce guard.
- Left out: promo tier and tokenless path (the user did not ask for them).
- Checked Umair's newer commits `fb81980`, `78e4740`, `a74c055` (2026-12-22: realtime fallback model, Travel Route Map fallback): not relevant here.

## LFT00258 notes (what was copied, what differs)
Copied from ACD00308 and Genora as is: tiers, per-IP floor cap, promo grant and hook, config row, 425 / 403 / `floor_ip_cap` shapes, tokenless path
(default OFF, 422). Defaults 3 per day (floor), 100 (promo), 200 new failing devices per IP, tokenless 30 per IP and 3600 s: the user said "use it".
Deliberate differences: chat only (no video settings), the passing-device tier is still metered (150 a day), the code default for the mode is `enforce`
(the env files ship `monitor`), the extra hardening from ADR00328 (413 body caps, bounded Google timeouts) stays.

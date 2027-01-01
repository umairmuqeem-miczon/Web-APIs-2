# Self-review checklist (run on your own diff before opening a PR)

> Copied from Web-APIs on 2026-12-23. Project ids, PRs, commits and file paths below refer to that repository unless stated otherwise.

Built from the reviewer comments on PRs #32 to #168 (about 87 comments). Each item is a question, the PR that taught it, and a quick check.
Do it with `git diff main...HEAD`, not from memory. If you can't answer a question, ask the AI: "explain this line and what breaks without it".

## 1. Waiting and time
- [ ] **Does every outside call have a timeout?** (PR #116, #136, #144, #145, #141, #120, #109: Google token refresh waits 120 s; OpenAI can stall)
  Check: `grep -n "requests\.\|\.refresh(" <changed files>`; every hit has `timeout=` or a bounded request class.
- [ ] **Is the inner timeout smaller than the outer one?** (PR #136: 60 s call inside a 30 s worker = killed worker, 502; PR #87: raising gunicorn to 180 s only makes a hang last longer)
  Check: request-path timeouts < gunicorn `--timeout`. Long timeouts only for background jobs.
- [ ] **Does the limit cover the whole call?** (VDM00138, PR #2: `timeout=` bounds each wait, not the sum, and `iter_content()` checks the clock only
  after a full chunk: a 2 s limit took 19.5 s) Check: run it against a local server that sends one byte at a time.
- [ ] **Is the same lookup asked from the provider again and again, and what happens while the provider is down?** (VDM00138 lyrics, PR #2)
- [ ] **Does this hold a lock, worker or memory while it waits?** (PR #144, #109: refresh inside `_credentials_lock`; PR #89: `file.read()` of a whole upload)
  Check: network calls outside locks; uploads have a size cap and are streamed, not read whole.

## 2. Money and abuse
- [ ] **Who pays, and what stops one install from running up the bill?** (PR #117, #115, #113, #112, #109)
  Check: reserve before the paid call, release on non-2xx / timeout / exception, own daily cap in settings and `example.env`, 429 past the cap.
- [ ] **Is every computed value actually used?** (PR #115, #109: integrity tier was set and never read)
- [ ] **What can a hostile or buggy client send?** (PR #113: deep JSON caused RecursionError = 500; PR #89: multi-GB file)
  Check: size caps, depth guard, bad input returns a clean 400.

- [ ] **Do validation patterns use `fullmatch` and ASCII classes?** (VDM00138: `$` accepts a trailing newline, `\d` accepts Arabic digits, `..` changed
  the upstream path) Check: send the bad value and count the upstream calls; a 400 can come from the provider, already paid for.
- [ ] **Is every error JSON in our shape?** (VDM00138: 405, unknown route, parameter flood and a non-ASCII signature gave HTML or 500)

## 3. Auth
- [ ] **Could a stolen token be replayed?** (PR #101, #96, #90, #89: signing key dropped, signature never verified)
- [ ] **Does a rejected request drain its body first?** (PR #102: otherwise the client sees a connection reset, not a 401)
- [ ] **Does every route of this kind have the same auth as its siblings?** (PR #32 HMAC missing; PR #60 one view could use another project's key)

## 4. Copying from a sibling
- [ ] **What did the original have that my diff deletes?** (PR #47 image cap and moderation removed; PR #94 key removed; PR #117 quota removed)
  Check: diff my module against the source, justify every removed line.
- [ ] **Did every fix that exists elsewhere in the repo come along?** (same unbounded refresh copied 7 times)
  Check: `git log --all --oneline -- <sibling file>` and grep the siblings for timeouts, caps, refunds.

## 5. What the app sees when it fails
- [ ] **Is the status code honest?** (PR #44: a safety block returned 500, should be 422; PR #113: provider outage returned 403 "device not certified", should be retryable 503; PR #142: verified device got 403, should be 409)
- [ ] **Is the error shape ours, and does it leak nothing?** (PR #101: upstream error bodies relayed verbatim, exposing our plan and quota)
- [ ] **Does one bad item fail the whole batch?** (PR #117: one bad productId aborted subscription grants)

## 6. Concurrency and cache
- [ ] **What if two requests arrive at once?** (PR #165: waiters gave up after 3 s and each made its own paid call; PR #136: counter expired between `add` and `incr` = ValueError = 500)
  Check: counters wrapped in try/except, waiters wait as long as the first call, otherwise serve the last cached value.
- [ ] **Can a cached value go stale in a way that matters?** (PR #165: prices stale pre-market)
- [ ] **What empties this table, and what happens when it is full?** (VDM00138, PR #2: saving stopped for good at 100,000 and waiters queued)

## 7. Config and defaults
- [ ] **Did I change only my own lines in `example.env`?** (PR #142: find-and-replace corrupted six lines, would have broken live apps)
  Check: `git diff main -- example.env` read line by line; only my block changed. Never print values: use `git diff --stat` and line counts.
- [ ] **Does every variable have a value or a placeholder, and does the name match `env(...)` in settings?** (PR #149, #143, #136)
- [ ] **Is the default what the owner wants?** (PR #158 visible-by-default; PR #96 signing on from day one for a new project; fallback flags)
- [ ] **Did I ask the owner for limits instead of guessing?** (PR #149, #109 set the numbers)

## 8. Resources and repo hygiene
- [ ] **What does this cost while idle?** (PR #136: a 24/7 process for a 5-second job; PR #108: extra volumes and gunicorn config)
- [ ] **Is anything dev-only shipping?** (PR #136: bind-mounted repo in production)
- [ ] **Did I add a report or extra file?** (PR #158: `qa/QA-*.md` rejected)

## 9. Proof
- [ ] **Does the test pass in a clean environment, with no local keys?** (PR #116: a missing dummy key made a test fail in CI)
- [ ] **Did I show the "did not happen" test fail once with the fix broken?**
- [ ] **Did I run the real thing, not only mocks?** (lessons.md section 5, item 7)

When a reviewer finds something new, add the question here and the mistake to `lessons.md`.

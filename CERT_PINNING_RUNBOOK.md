# Certificate Pinning — Server/Ops Runbook (generic.mindlinktechnology.com)

Certificate pinning is the last control that closes the only realistic way an attacker
could read a `session_key` / bearer token off the wire: putting their own CA cert in an
HTTPS proxy (Proxyman/Charles) on a device they control. With pinning, the app refuses any
TLS cert that isn't ours, so that capture path is shut on any non-rooted device.

**Pinning itself is implemented in the Android app** (see `genora_proxy/ANDROID_GENORA_PLAY_INTEGRITY_INTEGRATION.md`,
Part 3). There is **no Django/backend code** for it. This runbook is the **server/ops** side:
choosing and supplying the pins, keeping the pinned key stable, and owning renewals so the
app never gets locked out.

---

## Strategy: pin the LEAF public key + a backup, with certbot key-reuse

Our cert is **Let's Encrypt** (90-day, auto-renew; currently issued by intermediate `YE1`).
Two facts drive the strategy:

- Let's Encrypt **rotates the leaf key on every renewal by default** → pinning the leaf *as-is*
  would break the app every ~90 days.
- Let's Encrypt is **actively rotating intermediates/roots** (we're on the new "Root YE" chain),
  so pinning their CA is fragile long-term and can brick on a surprise CA change.

So we pin **our own leaf public key and keep that key stable across renewals** (certbot
`--reuse-key`), plus a **backup pin we control**. This is fully under our control and immune to
Let's Encrypt's CA/root churn. (OWASP-recommended approach for pinning + short-lived certs.)

The app pins a **set of two**: `[ primary (current leaf), backup (offline key) ]`. A pin-set
passes if *any* pin matches, so the backup lets us swap keys in an emergency without bricking
installed apps.

---

## Automatic adoption on renewal (NO app update, NO changing values in the app)

This is the whole point of the strategy: **renewed certificates are adopted automatically** and
the app never needs a Play Store update for a renewal.

- **How it works:** with `--reuse-key` the 90-day renewal keeps the **same public key → same pin**,
  so every renewed cert still matches the pin the app already ships. Nothing in the app changes.
- **Even a key change needs no app update:** if the key ever must change (compromise), re-issue the
  cert on the **backup key the app already pins** — installed apps keep working immediately.
- The pin value in the app therefore stays constant for the life of the key. You only ship a new
  pin in a *future routine* release (not time-critical) when replenishing a used backup.

**Do NOT rely on the NSC `expiration` date for automatic adoption** — when it passes, pinning simply
stops being enforced (fails open). That avoids a brick but silently drops protection. Automatic
adoption must come from **key-reuse**, with `expiration` only as a far-future last-resort valve.

### Safeguard: pin-drift monitor (so you know key-reuse is holding)
`scripts/check_cert_pin.sh` reads the live cert's pin and verifies it is still one the app pins.
Run it from cron so a renewal that accidentally changed the key alerts you **early** — while the
current cert is still valid — instead of users hitting a hard failure later.

```bash
# hourly cron; set the app's pins (primary + backup) so both are accepted
CERT_PIN_EXPECTED="NplWqCiYrwybf/pRtzuwh+NPEkJDIs6F1ud3zFiYsyU= <BACKUP_PIN>" \
  /path/to/scripts/check_cert_pin.sh
# exit 0 = OK, exit 1 = DRIFT (act before the cert swaps), exit 2 = couldn't read cert
```
Wire exit!=0 into your existing alerting (same place `scripts/genora_autoban.sh` reports to).

---

## Pins to hand the Android dev

- **Primary (current leaf):**
  ```
  sha256/NplWqCiYrwybf/pRtzuwh+NPEkJDIs6F1ud3zFiYsyU=
  ```
  (Valid as long as key-reuse is enabled — see next section. Re-derive anytime with the command
  at the bottom.)
- **Backup:** generate it (below) and send that `sha256/…` value too. **Always ship two pins.**

---

## Step 1 — Enable certbot key-reuse (CRITICAL, do before the next renewal)

The current cert expires **2026-11-25**. If key-reuse is **not** enabled before certbot renews,
the leaf key changes, the primary pin above becomes wrong, and pinned apps lose access. Enable it:

```bash
# Option A: set it in the renewal config (persists for all future renewals)
#   edit /etc/letsencrypt/renewal/generic.mindlinktechnology.com.conf
#   under [renewalparams] add:   reuse_key = True

# Option B: pass it on renew
certbot renew --reuse-key --cert-name generic.mindlinktechnology.com
```

After this, every renewal keeps the same key → the primary pin stays valid indefinitely.

> If a renewal already happened with a new key, re-derive the primary pin (bottom command) and
> send the dev the updated value before they ship.

## Step 2 — Generate the BACKUP key + pin (run in a SECURE ops environment)

Do **not** generate this in a shared/CI/AI session — the private key is a long-lived secret.
On a secure host:

```bash
openssl genrsa -out genora_tls_backup.key 2048
# the backup PIN (send this sha256/... to the dev):
echo -n "sha256/"; openssl rsa -in genora_tls_backup.key -pubout -outform der 2>/dev/null \
  | openssl dgst -sha256 -binary | openssl enc -base64
```

Store `genora_tls_backup.key` **offline** (password manager / secret vault) — **never commit it**
(see the secrets-in-git note; `secrets/` should be moved out of git anyway). You only ever load
it onto the server if you have to switch keys in an emergency.

## Step 3 — Hand the dev the two pins + domain
Domain `generic.mindlinktechnology.com`, primary pin (Step above), backup pin (Step 2). The dev
implements the pin-set (Android Part 3).

---

## Renewal & rotation rules (the thing that prevents an outage)

**Golden rule: the pinned key must never change on the server before an app update carrying the
new pin has rolled out.** Because key-reuse is on, normal renewals keep the same key and need **no**
coordination. You only coordinate when the *key itself* must change:

- **Planned key change** (e.g. rotating the TLS key): (1) pick the new key (or your backup key),
  compute its pin, (2) ship an app update whose pin-set includes **both** old and new pins, (3) wait
  for adoption, (4) then switch the server to the new key, (5) later drop the old pin in a future app
  version.
- **Emergency (key compromised):** reissue the cert using the **backup key** (already pinned in the
  app) and deploy — installed apps keep working with **no update needed**. Then generate a fresh
  backup, ship it in the next app release, and retire the compromised pin.
- **Set a reminder** ~1 month before the pin-set `expiration` the app ships with, to refresh pins.

---

## Verify pinning works (after the app ships a release build)
- On a **release** build, open the app through Proxyman/Charles with their CA installed → it must
  **fail to connect** to `generic.mindlinktechnology.com`. That failure is the proof pinning is on.
- Normal usage (no proxy) must be unaffected.

## Re-derive the primary (leaf) pin anytime
```bash
host=generic.mindlinktechnology.com
echo -n "sha256/"; echo | openssl s_client -servername "$host" -connect "$host":443 2>/dev/null \
  | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der 2>/dev/null \
  | openssl dgst -sha256 -binary | openssl enc -base64
```

## Your-side checklist
- [ ] Enable certbot `reuse_key` **before 2026-11-25** (Step 1) — this is what makes renewals adopt
      automatically with no app update.
- [ ] Generate the backup key + pin on a secure host; store the key offline (Step 2).
- [ ] Send the dev: domain + primary pin + backup pin.
- [ ] Deploy `scripts/check_cert_pin.sh` on an hourly cron with `CERT_PIN_EXPECTED` set to both pins;
      alert on exit!=0 so a key-reuse failure is caught before users are affected.
- [ ] Add a calendar reminder to refresh pins before the app's pin-set `expiration`.
- [ ] (Related) move `secrets/` out of git so keys aren't committed.

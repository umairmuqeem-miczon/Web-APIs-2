# Certificate (TLS) Pinning — for ANY app in this project (Android & iOS)

Pin the backend's TLS certificate so the app refuses any connection that isn't our real server.
This stops an attacker reading tokens/traffic with an HTTPS proxy (Proxyman/Charles) on a device
they control. **This is client-side only** and is **independent of each app's auth logic** — the
same pinning config works for every app in this project, on both Android and iOS.

## Domain & pins

All our apps talk to one domain:

- **Domain:** `generic.mindlinktechnology.com`
- **Primary pin:** `sha256/NplWqCiYrwybf/pRtzuwh+NPEkJDIs6F1ud3zFiYsyU=`
- **Backup pin:**  `sha256/DBjrusaBxK7r2/GHkOlSZh5dijQt0SJ9Zw1mV8kCeQE=`

> Always ship **both** pins (primary + backup). The backup lets the backend rotate the server key in
> an emergency without an app update. The pin value is the base64 string; drop the `sha256/` prefix
> where the API wants only the base64 (e.g. Android NSC, TrustKit).

---

## Android — Network Security Config *or* OkHttp (pick one)

**Network Security Config** (`res/xml/network_security_config.xml`, referenced from the manifest):
```xml
<network-security-config>
  <domain-config>
    <domain includeSubdomains="true">generic.mindlinktechnology.com</domain>
    <!-- `expiration` here is NOT the TLS certificate's expiry. It is a client-side
         "enforce pinning until this date" safety valve. See "About the expiration date" below.
         Bump it forward on every app release. -->
    <pin-set expiration="2028-06-01">
      <pin digest="SHA-256">NplWqCiYrwybf/pRtzuwh+NPEkJDIs6F1ud3zFiYsyU=</pin>
      <pin digest="SHA-256">DBjrusaBxK7r2/GHkOlSZh5dijQt0SJ9Zw1mV8kCeQE=</pin>
    </pin-set>
  </domain-config>
</network-security-config>
```
(The `<pin>` value is the base64 part **without** the `sha256/` prefix.)

**OkHttp:**
```kotlin
val pinner = CertificatePinner.Builder()
    .add("generic.mindlinktechnology.com", "sha256/NplWqCiYrwybf/pRtzuwh+NPEkJDIs6F1ud3zFiYsyU=")
    .add("generic.mindlinktechnology.com", "sha256/DBjrusaBxK7r2/GHkOlSZh5dijQt0SJ9Zw1mV8kCeQE=")
    .build()
val client = OkHttpClient.Builder().certificatePinner(pinner).build()
```

---

## iOS — TrustKit (recommended) *or* native URLSession

The pins are **SPKI SHA-256, base64** — the exact same values Android uses.

**TrustKit** (simplest; requires ≥2 pins, which we have):
```swift
import TrustKit

let trustKitConfig: [String: Any] = [
  kTSKSwizzleNetworkDelegates: false,
  kTSKPinnedDomains: [
    "generic.mindlinktechnology.com": [
      kTSKEnforcePinning: true,
      kTSKIncludeSubdomains: true,
      // Same safety valve as Android's `expiration` — see "About the expiration date" below.
      // Bump this forward on every app release.
      kTSKExpirationDate: "2028-06-01",
      kTSKPublicKeyHashes: [
        "NplWqCiYrwybf/pRtzuwh+NPEkJDIs6F1ud3zFiYsyU=",   // primary
        "DBjrusaBxK7r2/GHkOlSZh5dijQt0SJ9Zw1mV8kCeQE="    // backup
      ]
    ]
  ]
]
TrustKit.initSharedInstance(withConfiguration: trustKitConfig)
// Then route your URLSession delegate's auth challenge through TrustKit's pinning validator.
```

**Alamofire** (if you use it):
```swift
let evaluators: [String: ServerTrustEvaluating] = [
  "generic.mindlinktechnology.com": PublicKeysTrustEvaluator()  // pin public keys
]
let session = Session(serverTrustManager: ServerTrustManager(evaluators: evaluators))
```

**Native URLSession** (no dependency; more code): in
`urlSession(_:didReceive:completionHandler:)`, extract the server public key, compute its
**SPKI SHA-256** (base64), and compare against the two pins above; cancel the challenge on mismatch.
Prefer TrustKit unless you specifically want zero dependencies.

---

## Rules (both platforms)
- Ship **both** pins (never only one).
- **Keep an `expiration` (anti-brick safety valve)** and bump it forward on each app release
  (Android NSC `expiration`; iOS TrustKit `kTSKExpirationDate`). It ensures that if pinning ever
  couldn't match, apps auto-recover instead of locking users out — losing pinning temporarily is a
  far safer failure than a bricked app.
- Don't generate or hardcode keys yourself — use the pin strings above.
- **No app update is needed when our cert renews** — the server keeps the same key, so these pins
  keep matching. We will always send you a new pin (in an app update) *before* ever changing the key.

## About the `expiration` date (when and how to update it)

**It is NOT the TLS certificate's expiry.** Don't confuse these three separate things:

| Thing | What it is | Who handles it |
|---|---|---|
| TLS certificate expiry (~90 days) | when our Let's Encrypt cert expires; auto-renewed server-side | backend (automatic) |
| The pins above | derived from our server key, which we **keep the same** across renewals, so the pins **never change** on normal renewals | backend |
| **`expiration` / `kTSKExpirationDate`** (this value) | a **client-side "enforce pinning until this date"** safety valve — unrelated to the cert | **app dev** |

**What it does:** while today's date is **before** `expiration`, pinning is fully enforced (working).
**After** that date, the OS stops enforcing pinning (the app still works, just unprotected). It exists
so that in a catastrophe (if the pins ever couldn't match), apps **auto-recover** instead of being
permanently locked out — losing pinning temporarily is a far safer failure than a bricked app.

**When to update it:** on **every app release**, set it to roughly **18–24 months in the future**
(currently `2028-06-01`). Since you ship updates more often than that, pinning never actually lapses —
each release quietly pushes the date forward.

**How to update it:** change **only this date** (Android `expiration`, iOS `kTSKExpirationDate`),
rebuild, ship. **Do not change the pins** — the pins stay the same because our server key stays the
same. (OkHttp has no expiration field, so there's nothing to update there.)

**You only ever change the PINS if** we explicitly send you a new pin after rotating our server key
(rare, emergency only — we'll tell you). Routine cert renewals never change the pins.

## Acceptance test
On a **release** build, open the app through Proxyman/Charles (with their CA installed) → it must
**fail to connect** to `generic.mindlinktechnology.com`. That failure proves pinning works. Normal
use (no proxy) must be unaffected.

---

### Scope note
This document covers **only certificate pinning**, which is identical for every app in this project
and for both Android and iOS. It does **not** cover any app's auth / attestation / request-signing —
those are per-app and documented separately for each app.

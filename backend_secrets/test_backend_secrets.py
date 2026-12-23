"""
Tests for the backend secret store: envelope crypto, the runtime secrets-client
(cache + invalidation), and the signed upsert endpoint (HMAC + replay + tiers).
"""
import hashlib
import hmac
import json
import os
import tempfile
import time

from cryptography.fernet import Fernet
from django.db import connection
from django.test import SimpleTestCase, TestCase, override_settings
from django.test.utils import CaptureQueriesContext

from backend_secrets import crypto, reroll, store
from backend_secrets.models import BackendSecret, BackendSecretApplyState

_KEK_A = Fernet.generate_key().decode()
_KEK_B = Fernet.generate_key().decode()
_TMP = tempfile.mkdtemp()

_TEST = dict(
    SECRET_STORE_KEYS=[_KEK_A],
    SECRET_PUSH_SECRET="push-shared-secret",
    SECRETS_DIR=_TMP,
    BACKEND_SECRET_PROJECT_KEY="TST00001",
    BACKEND_SECRET_ENVIRONMENT="production",
    SECRET_REROLL_COMMAND="",
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
)


@override_settings(**_TEST)
class EnvelopeCryptoTests(SimpleTestCase):
    def setUp(self):
        crypto.reset_key_cache()

    def tearDown(self):
        crypto.reset_key_cache()

    def test_value_round_trip_uses_distinct_deks(self):
        c1, w1 = crypto.encrypt_value("sk-123")
        c2, w2 = crypto.encrypt_value("sk-123")
        self.assertNotIn("sk-123", c1)
        # Same plaintext → different ciphertext AND different wrapped DEKs.
        self.assertNotEqual(c1, c2)
        self.assertNotEqual(w1, w2)
        self.assertEqual(crypto.decrypt_value(c1, w1), "sk-123")

    def test_db_dump_without_kek_cannot_decrypt(self):
        ciphertext, wrapped = crypto.encrypt_value("topsecret")
        # Attacker has ciphertext + wrapped_dek but a WRONG/absent KEK.
        with override_settings(SECRET_STORE_KEYS=[_KEK_B]):
            crypto.reset_key_cache()
            with self.assertRaises(crypto.SecretStoreError):
                crypto.decrypt_value(ciphertext, wrapped)
        crypto.reset_key_cache()

    def test_bytes_round_trip(self):
        data = b'{"a":1}\x00\xff'
        c, w = crypto.encrypt_bytes(data)
        self.assertEqual(crypto.decrypt_bytes(c, w), data)

    def test_tamper_raises(self):
        c, w = crypto.encrypt_value("v")
        with self.assertRaises(crypto.SecretStoreError):
            crypto.decrypt_value(c[:-4] + "zzzz", w)

    def test_kek_rotation_rewraps_without_rewriting_ciphertext(self):
        ciphertext, wrapped = crypto.encrypt_value("rotate-me")
        with override_settings(SECRET_STORE_KEYS=[_KEK_B, _KEK_A]):  # new KEK first
            crypto.reset_key_cache()
            new_wrapped = crypto.rewrap_dek(wrapped)
            self.assertNotEqual(new_wrapped, wrapped)
            # Ciphertext is untouched; the re-wrapped DEK still decrypts it.
            self.assertEqual(crypto.decrypt_value(ciphertext, new_wrapped), "rotate-me")
        crypto.reset_key_cache()


@override_settings(**_TEST)
class StoreTests(TestCase):
    def setUp(self):
        crypto.reset_key_cache()
        store.invalidate_all()

    def test_get_secret_reads_and_caches(self):
        store.upsert_text("TST00001", "production", "GEMINI_API_KEY", "abc", is_live=True)
        self.assertEqual(store.get_secret("GEMINI_API_KEY"), "abc")
        # Mutate the row directly in the DB; cached read still returns the old value.
        BackendSecret.objects.filter(key="GEMINI_API_KEY").update(ciphertext="", wrapped_dek="")
        self.assertEqual(store.get_secret("GEMINI_API_KEY"), "abc")  # served from cache
        # Invalidation forces a fresh read, which now reflects the emptied row.
        store.invalidate("TST00001", "production", "GEMINI_API_KEY")
        self.assertEqual(store.get_secret("GEMINI_API_KEY", default="GONE"), "")

    def test_upsert_invalidates_so_new_value_is_live(self):
        store.upsert_text("TST00001", "production", "K", "v1", is_live=True)
        self.assertEqual(store.get_secret("K"), "v1")
        store.upsert_text("TST00001", "production", "K", "v2", is_live=True)
        self.assertEqual(store.get_secret("K"), "v2")  # no redeploy, live

    def test_missing_secret_returns_default(self):
        self.assertEqual(store.get_secret("NOPE", default="d"), "d")

    def test_file_secret_materialises_and_path_is_served(self):
        path = store.upsert_file("TST00001", "production", "sa.json", b'{"x":1}', is_live=True)
        self.assertEqual(path, "secrets/sa.json")
        on_disk = os.path.join(_TMP, "sa.json")
        self.assertTrue(os.path.exists(on_disk))
        with open(on_disk, "rb") as fh:
            self.assertEqual(fh.read(), b'{"x":1}')

    def test_materialize_all_files_recovers_from_store(self):
        store.upsert_file("TST00001", "production", "boot.json", b"data", is_live=True)
        os.remove(os.path.join(_TMP, "boot.json"))
        n = store.materialize_all_files("TST00001", "production")
        self.assertEqual(n, 1)
        self.assertTrue(os.path.exists(os.path.join(_TMP, "boot.json")))


@override_settings(**_TEST)
class RerollTests(SimpleTestCase):
    def test_render_managed_env_quotes_and_sorts(self):
        text = reroll.render_managed_env({"B": "two", "A": "a b"})
        self.assertEqual(text, 'A="a b"\nB=two\n')

    def test_apply_tier2_deferred_writes_fragment(self):
        result = reroll.apply_tier2("TST00001", "production", {"SECRET_KEY": "k"})
        self.assertEqual(result, "deferred")
        frag = os.path.join(_TMP, "managed.production.env")
        self.assertTrue(os.path.exists(frag))
        with open(frag) as fh:
            self.assertIn("SECRET_KEY=k", fh.read())


@override_settings(**_TEST)
class PerfTests(TestCase):
    """Proves the runtime read path is O(1) amortised: one indexed query on a cold
    miss, zero queries once cached (positive OR negative), so warm requests touch
    neither the DB nor the crypto layer."""

    def setUp(self):
        crypto.reset_key_cache()
        store.invalidate_all()

    def test_get_secret_one_indexed_query_then_cached(self):
        store.upsert_text("TST00001", "production", "GEMINI_API_KEY", "abc", is_live=True)
        store.invalidate_all()  # simulate a cold worker
        with self.assertNumQueries(1):          # single point-lookup on the unique index
            self.assertEqual(store.get_secret("GEMINI_API_KEY"), "abc")
        with self.assertNumQueries(0):          # warm: no DB, no decrypt
            self.assertEqual(store.get_secret("GEMINI_API_KEY"), "abc")

    def test_missing_key_negative_cached(self):
        store.invalidate_all()
        with self.assertNumQueries(1):
            store.get_secret("NOT_THERE", default="d")
        with self.assertNumQueries(0):          # negative result cached — no repeat DB hits
            store.get_secret("NOT_THERE", default="d")

    def test_many_distinct_reads_are_point_lookups_not_nplus1(self):
        for i in range(10):
            store.upsert_text("TST00001", "production", f"K{i}", f"v{i}", is_live=True)
        store.invalidate_all()
        # 10 distinct keys cold = 10 point lookups (not a join/N+1); then all cached.
        with self.assertNumQueries(10):
            for i in range(10):
                store.get_secret(f"K{i}")
        with self.assertNumQueries(0):
            for i in range(10):
                store.get_secret(f"K{i}")


@override_settings(**_TEST)
class BulkApplyTests(TestCase):
    """The push write path must be O(1) in #secrets (bulk), not O(n) per-key, and
    must write/invalidate ONLY what actually changed."""

    def setUp(self):
        crypto.reset_key_cache()
        store.invalidate_all()

    def _apply(self, n):
        BackendSecret.objects.all().delete()
        store.invalidate_all()
        items = [(f"K{i}", f"v{i}", True) for i in range(n)]
        with CaptureQueriesContext(connection) as ctx:
            store.apply_secrets("TST00001", "production", items, [])
        return len(ctx.captured_queries)

    def test_query_count_is_constant_not_per_key(self):
        # Same number of queries for 5 keys as for 25 → O(1) in secret count.
        self.assertEqual(self._apply(5), self._apply(25))

    def test_repush_unchanged_writes_nothing(self):
        items = [(f"K{i}", f"v{i}", True) for i in range(5)]
        store.apply_secrets("TST00001", "production", items, [])
        r2 = store.apply_secrets("TST00001", "production", items, [])
        self.assertEqual((r2["created"], r2["updated"], r2["changed"]), (0, 0, 0))

    def test_only_changed_rows_are_written(self):
        items = [(f"K{i}", f"v{i}", True) for i in range(5)]
        store.apply_secrets("TST00001", "production", items, [])
        items[2] = ("K2", "CHANGED", True)
        r = store.apply_secrets("TST00001", "production", items, [])
        self.assertEqual((r["created"], r["updated"], r["changed"]), (0, 1, 1))
        self.assertEqual(store.get_secret("K2"), "CHANGED")

    def test_new_and_changed_mix(self):
        store.apply_secrets("TST00001", "production", [("A", "1", True)], [])
        r = store.apply_secrets("TST00001", "production",
                                [("A", "1", True), ("B", "2", True)], [])  # A same, B new
        self.assertEqual((r["created"], r["updated"], r["changed"]), (1, 0, 1))


@override_settings(**_TEST)
class FileSecretApiTests(TestCase):
    """File secrets served live from the DB in-memory (no disk needed)."""

    def setUp(self):
        crypto.reset_key_cache()
        store.invalidate_all()

    def test_get_file_and_json_from_db_without_disk(self):
        store.upsert_file("TST00001", "production", "sa.json",
                          b'{"type":"service_account","x":1}', is_live=True)
        # Delete the materialised file — get_secret_file must still work from the DB.
        os.remove(os.path.join(_TMP, "sa.json"))
        self.assertEqual(store.get_secret_file("__file__:sa.json"),
                         b'{"type":"service_account","x":1}')
        self.assertEqual(store.get_secret_json("__file__:sa.json")["type"], "service_account")

    def test_file_read_cached_warm_zero_queries(self):
        store.upsert_file("TST00001", "production", "k.json", b'{"a":1}', is_live=True)
        store.invalidate_all()
        with self.assertNumQueries(1):
            store.get_secret_file("__file__:k.json")
        with self.assertNumQueries(0):
            store.get_secret_file("__file__:k.json")

    def test_push_invalidates_file_cache(self):
        store.apply_secrets("TST00001", "production", [], [("c.json", b'{"v":1}', True)])
        self.assertEqual(store.get_secret_json("__file__:c.json")["v"], 1)
        store.apply_secrets("TST00001", "production", [], [("c.json", b'{"v":2}', True)])
        self.assertEqual(store.get_secret_json("__file__:c.json")["v"], 2)  # cache cleared on push

    def test_two_row_path_key_bridges_to_bytes(self):
        # Importer shape: a text path row + a __file__ bytes row; the same logical
        # (path) key resolves to the bytes.
        store.upsert_text("TST00001", "production", "X_CREDENTIALS_PATH",
                          "/code/secrets/bridge.json", is_live=False)
        store.upsert_file("TST00001", "production", "bridge.json", b'{"bridged":true}', is_live=False)
        store.invalidate_all()
        self.assertEqual(store.get_secret_json("X_CREDENTIALS_PATH"), {"bridged": True})

    def test_missing_file_returns_none(self):
        self.assertIsNone(store.get_secret_file("__file__:nope.json"))
        self.assertIsNone(store.get_secret_json("__file__:nope.json"))


def _signed_body(secret, maps, nonce="n1", ts=None, version=1):
    envelope = {"project_key": "TST00001", "environment": "production", "version": version,
                "ts": int(ts if ts is not None else time.time()), "nonce": nonce}
    envelope.update(maps)
    body = json.dumps(envelope, separators=(",", ":"), sort_keys=True)
    sig = hmac.new(secret.encode(), body.encode(), hashlib.sha256).hexdigest()
    return body, sig


@override_settings(**_TEST)
class UpsertViewTests(TestCase):
    URL = "/api/_internal/secrets/upsert"

    def setUp(self):
        crypto.reset_key_cache()
        store.invalidate_all()

    def _post(self, body, sig):
        return self.client.post(self.URL, data=body, content_type="application/json",
                                HTTP_X_SIGNATURE=sig)

    def test_disabled_without_secret(self):
        with override_settings(SECRET_PUSH_SECRET=""):
            body, sig = _signed_body("x", {"live": {}, "live_files": {}, "env": {}, "env_files": {}})
            self.assertEqual(self._post(body, sig).status_code, 503)

    def test_bad_signature_rejected(self):
        body, _ = _signed_body("push-shared-secret", {"live": {"A": "1"}, "live_files": {},
                                                      "env": {}, "env_files": {}})
        self.assertEqual(self._post(body, "deadbeef").status_code, 401)

    def test_valid_push_stores_live_and_env(self):
        maps = {"live": {"GEMINI_API_KEY": "abc"}, "live_files": {},
                "env": {"SECRET_KEY": "django"}, "env_files": {}}
        body, sig = _signed_body("push-shared-secret", maps)
        resp = self._post(body, sig)
        self.assertEqual(resp.status_code, 200)
        out = resp.json()
        self.assertEqual(out["status"], "applied")
        self.assertEqual(out["live"], 1)
        self.assertEqual(out["env"], 1)
        self.assertEqual(out["reroll"], "deferred")
        # Tier 1 is live via the secrets-client.
        self.assertEqual(store.get_secret("GEMINI_API_KEY"), "abc")
        # Tier 2 stored (is_live=False) and written to the managed fragment.
        self.assertFalse(BackendSecret.objects.get(key="SECRET_KEY").is_live)
        self.assertTrue(os.path.exists(os.path.join(_TMP, "managed.production.env")))
        # Response never echoes a value.
        self.assertNotIn("abc", resp.content.decode())

    def test_replay_stale_timestamp_rejected(self):
        maps = {"live": {"A": "1"}, "live_files": {}, "env": {}, "env_files": {}}
        body, sig = _signed_body("push-shared-secret", maps, nonce="old", ts=time.time() - 10_000)
        self.assertEqual(self._post(body, sig).status_code, 401)

    def test_replay_reused_nonce_rejected(self):
        maps = {"live": {"A": "1"}, "live_files": {}, "env": {}, "env_files": {}}
        body, sig = _signed_body("push-shared-secret", maps, nonce="same")
        self.assertEqual(self._post(body, sig).status_code, 200)
        # Exact same body+nonce again → replay.
        self.assertEqual(self._post(body, sig).status_code, 401)

    def test_idempotent_no_op_on_same_content(self):
        maps = {"live": {"A": "1"}, "live_files": {}, "env": {}, "env_files": {}}
        b1, s1 = _signed_body("push-shared-secret", maps, nonce="a", version=1)
        self.assertEqual(self._post(b1, s1).json()["status"], "applied")
        # Same content, fresh nonce/version → backend recognises the hash, no-ops.
        b2, s2 = _signed_body("push-shared-secret", maps, nonce="b", version=2)
        self.assertEqual(self._post(b2, s2).json()["status"], "nochange")

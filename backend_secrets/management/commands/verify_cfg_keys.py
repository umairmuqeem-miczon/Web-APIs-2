"""
verify_cfg_keys — audit every provider API key the codebase reads through cfg()
and report, for each, whether it currently resolves from the backend_secrets
store (i.e. delivered from TaskZone) or from the env/settings fallback.

Prints only key NAMES and a status — never a secret value.

Status meanings:
  STORE     cfg() is serving this key live from the store (TaskZone push landed).
  FALLBACK  not in the store yet; cfg() falls back to the env/settings value
            (works fine, just not store-backed — push it to see STORE).
  MISSING   neither the store nor the env fallback has a value -> this key would
            resolve empty. Investigate (bad name, not provisioned anywhere).

Usage:
    python manage.py verify_cfg_keys
    python manage.py verify_cfg_keys --only-problems   # hide STORE + FALLBACK rows
"""
import ast
import re
from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand

from backend_secrets import store
from backend_secrets.conf import _canonical_store_candidate

# A cfg() first-arg is a provider SECRET key (not a config value) when it names a
# provider and is not one of the app-config patterns below.
_PROVIDER = re.compile(
    r"OPENAI|OPEN_AI|OpenAI|GEMINI|Gemini|KLING|Kling|FOTOR|Fotor|_FAL\b|_Fal\b|"
    r"INWORLD|Inworld|HUME|Hume|ELEVEN|Eleven|ANTHROPIC|AVIATION|TWELVE|NEWSDATA|_API_KEY$"
)
_CONFIG = re.compile(
    r"ALLOW|REQUIRE|ENFORCE|PLAY_INTEGRITY|APPATTEST|PACKAGE|FALLBACK|_LOG|DETAIL|"
    r"STATUS|SIGNATURE|TRUST|SANDBOX|_MODEL|EFFORT|TIMEOUT|CONTEXT_SIZE|WEB_SEARCH|"
    r"CACHE|LIMIT|CEILING|TOLERANCE|DECODE|SLUG|TEAM_ID|BUNDLE|HMAC|KEY_ID|_SECRET$|"
    r"BASE_URL|EXCLUDE|MAX_IMAGE|MAX_WAIT|RESPONSE_MODEL|REALTIME_MODEL|PROJECT_KEY|"
    r"ENVIRONMENT|STORE_KEYS|PUSH_SECRET|CACHE_SECONDS"
)
# App packages to scan for cfg() calls.
_SCAN = ["genora_proxy", "generic_apis"]


def _is_key(name):
    return bool(_PROVIDER.search(name)) and not _CONFIG.search(name)


def _default_attr(default_node):
    """The settings attr used as the env fallback in a cfg(default=...) argument."""
    if default_node is None:
        return None
    for d in ast.walk(default_node):
        if (isinstance(d, ast.Call) and isinstance(d.func, ast.Name)
                and d.func.id == "getattr" and len(d.args) >= 2
                and isinstance(d.args[1], ast.Constant)):
            return d.args[1].value
        if (isinstance(d, ast.Attribute) and isinstance(d.value, ast.Name)
                and d.value.id == "settings"):
            return d.attr
    return None


def _discover(base):
    """Yield (name, project_key, fallback_attr) for every provider-key cfg() call."""
    seen = set()
    for pkg in _SCAN:
        root = base / pkg
        if not root.is_dir():
            continue
        for path in root.rglob("*.py"):
            if path.name.startswith("test_") or "migrations" in path.parts:
                continue
            try:
                tree = ast.parse(path.read_text(encoding="utf-8"))
            except SyntaxError:
                continue
            for n in ast.walk(tree):
                if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                        and n.func.id in ("cfg", "cfg_json", "cfg_file")):
                    continue
                if not (n.args and isinstance(n.args[0], ast.Constant)
                        and isinstance(n.args[0].value, str)):
                    continue
                name = n.args[0].value
                if not _is_key(name):
                    continue
                pid = None
                default = None
                for kw in n.keywords:
                    if kw.arg == "project_key" and isinstance(kw.value, ast.Constant):
                        pid = kw.value.value
                    if kw.arg == "default":
                        default = kw.value
                key = (name, pid)
                if key in seen:
                    continue
                seen.add(key)
                yield name, pid, _default_attr(default)


class Command(BaseCommand):
    help = "Report which provider cfg() keys resolve from the store vs env fallback (no values printed)."

    def add_arguments(self, parser):
        parser.add_argument("--only-problems", action="store_true",
                            help="Show only MISSING rows (hide STORE and FALLBACK).")

    def handle(self, *args, **opts):
        base = Path(settings.BASE_DIR)
        rows = sorted(_discover(base), key=lambda r: r[0].lower())
        counts = {"STORE": 0, "FALLBACK": 0, "MISSING": 0}
        width = max((len(n) for n, _, _ in rows), default=10)
        self.stdout.write(f"{'KEY (cfg store name)':<{width}}  {'PROJECT':<12}  STATUS")
        self.stdout.write("-" * (width + 30))
        for name, pid, fb_attr in rows:
            # Mirror cfg(): try the passed name, then the canonical
            # <PROJECT>_<PROVIDER>_API_KEY candidate the resolver uses.
            resolved_as = name
            try:
                in_store = store.get_secret(name, project_key=pid) is not None
                if not in_store:
                    cand = _canonical_store_candidate(name, pid)
                    if cand and store.get_secret(cand, project_key=pid) is not None:
                        in_store, resolved_as = True, cand
            except Exception:  # noqa: BLE001 — a store error must not abort the audit
                in_store = False
            # Fallback resolves via the explicit default=getattr(settings, "<attr>"),
            # or — for default="" calls where the store name IS the settings attr —
            # via cfg's internal getattr(settings, name). Mirror both.
            fb_ok = bool(getattr(settings, fb_attr or name, ""))
            if in_store:
                via = "" if resolved_as == name else f" as {resolved_as}"
                status, tag = "STORE", self.style.SUCCESS(f"STORE     from store (TaskZone){via} ✓")
            elif fb_ok:
                status, tag = "FALLBACK", self.style.WARNING("FALLBACK  env (not pushed yet)")
            else:
                status, tag = "MISSING", self.style.ERROR("MISSING   ⚠ store empty + env empty")
            counts[status] += 1
            if opts["only_problems"] and status != "MISSING":
                continue
            self.stdout.write(f"{name:<{width}}  {str(pid or '-'):<12}  {tag}")
        self.stdout.write("-" * (width + 30))
        self.stdout.write(
            f"total {sum(counts.values())}  |  STORE {counts['STORE']}  "
            f"FALLBACK {counts['FALLBACK']}  MISSING {counts['MISSING']}"
        )
        if counts["MISSING"]:
            self.stdout.write(self.style.ERROR(
                f"\n{counts['MISSING']} key(s) resolve empty — these need attention."))

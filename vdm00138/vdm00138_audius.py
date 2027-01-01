"""
VDM00138: the Audius API behind an allow-list, a shared call budget and our own saved copy (the only code that talks to
Audius).

  * Only the public music reads in RESOURCES can be asked for, every parameter is validated, and a user id is never
    passed on: no writes, no personal data. Wallet and balance fields are removed from every answer.
  * Saved copy (VDM00138_STORE_RESPONSES, ON by the project owner's decision of 2026-12-31; Audius's API terms allow only
    session caching unless Audius agrees in writing):
      ON   each answer is kept in VDM00138SavedAnswer. It is served as is for VDM00138_FRESH_SECONDS; after that Audius is
           asked again. When Audius cannot be asked (budget used up, 429, outage) the saved answer is served with
           `stale: true`. Identical requests arriving together make ONE Audius call. The table is kept at about
           MAX_SAVED_ROWS: the answers nobody asked for the longest make room, and the weekly run drops those of KEEP_DAYS.
      OFF  nothing is kept; every request goes to Audius, and "unavailable" is the answer when that is not possible.
  * Signed media links (`stream`, `download`, `preview`) are never saved: a live answer has them, a saved one does not, and
    the app then asks /tracks/<id>/stream.
  * A refusal (unknown id) is remembered for a few minutes, so asking again does not spend another call.

The structure follows ti00319_proxy.py in Web-APIs (allow-list, single-flight, stale fallback); its limits are reused.
"""

import hashlib
import json
import logging
import re
import time
from dataclasses import dataclass
from datetime import timedelta
from urllib.parse import urlencode

import requests
from django.conf import settings
from django.core.cache import cache
from django.db import DatabaseError, IntegrityError
from django.db.models import F
from django.utils import timezone
from urllib3.exceptions import HTTPError, ReadTimeoutError
from urllib3.util import Timeout

from backend_secrets.conf import cfg

from . import vdm00138_budget as budget
from .models import VDM00138SavedAnswer

logger = logging.getLogger(__name__)

BASE_URL = "https://api.audius.co/v1/"
CACHE_PREFIX = "vdm00138:audius:"

MAX_TEXT = 50                               # TI00319 MAX_SEARCH_LENGTH
MAX_IDS = 50                                # TI00319 MAX_QUOTE_SYMBOLS
MAX_LIMIT = 100                             # Audius's own page limit
MAX_BODY_BYTES = 8 * 1024 * 1024            # TI00319 MAX_BODY_BYTES
MAX_SAVED_BYTES = 2 * 1024 * 1024           # TI00319 HISTORY_MAX_PAYLOAD_BYTES
MAX_SAVED_ROWS = 100000                     # TI00319 HISTORY_MAX_ROWS
KEEP_DAYS = budget.WINDOW_DAYS              # an answer neither asked for nor refreshed for so long is dropped
DROP_ROWS = 1000                            # rows deleted at a time: short enough for a request and for the 8 s statement limit
COUNT_SECONDS = 300                         # how long the row count is reused; the table can grow past the maximum by that much

# TI00319: how long a refusal is remembered, a waiter waits before taking the stale copy, and a failure is shared.
NEGATIVE_TTL = {"not_found": 300, "invalid_request": 60, "not_streamable": 60}
FALLBACK_GRACE_SECONDS = 2.0
FAILURE_SECONDS = 5

CONNECT_TIMEOUT = 5
MONTH_USED_UP_PAUSE = 300                   # Audius caches its own 30-day count for 5 minutes

TIMES = ("week", "month", "year", "allTime")
SEARCH_KINDS = ("all", "users", "tracks", "playlists", "albums")
SORTS = ("relevant", "popular", "recent")
LIST_TYPES = ("playlist", "album")

ID_RE = re.compile(r"[A-Za-z0-9]{1,50}")
HANDLE_RE = re.compile(r"(?!\.{1,2}\Z)[A-Za-z0-9_.\-]{1,50}")    # "." and ".." would change the Audius path
NUMBER_RE = re.compile(r"[0-9]{1,6}")

BROKEN_TEXT = "\ufffd"     # what Django puts in place of bytes that are not valid UTF-8

PRIVATE_FIELDS = frozenset({
    "wallet", "erc_wallet", "spl_wallet", "spl_usdc_wallet", "spl_usdc_payout_wallet", "payout_wallet",
    "associated_wallets", "associated_sol_wallets", "balance", "associated_wallets_balance",
    "associated_sol_wallets_balance", "total_balance", "total_audio_balance", "waudio_balance",
})
MEDIA_LINKS = frozenset({"stream", "download", "preview"})


@dataclass(frozen=True)
class Resource:
    path: str                    # Audius path; "{target}" is the id or handle from our URL
    summary: str
    params: tuple = ()
    required: tuple = ()
    fixed: tuple = ()            # sent to Audius on every call
    savable: bool = True


LYRICS = "lyrics"              # saved in the same table by vdm00138_lyrics.py; not an Audius resource, so never refreshed
_PAGE = ("limit", "offset")
_SEARCH = ("query", *_PAGE, "genre", "sort_method")

RESOURCES = {
    "tracks": Resource("tracks", "Several tracks by id", ("ids",), ("ids",)),
    "tracks_trending": Resource("tracks/trending", "Trending tracks", (*_PAGE, "genre", "time")),
    "tracks_underground": Resource("tracks/trending/underground", "Trending underground tracks", _PAGE),
    "tracks_search": Resource("tracks/search", "Search tracks", _SEARCH, ("query",)),
    "tracks_recommended": Resource("tracks/recommended", "Recommended tracks", ("limit", "genre", "time")),
    "tracks_latest": Resource("tracks/latest", "Latest tracks", (*_PAGE, "genre")),
    "tracks_most_shared": Resource("tracks/most-shared", "Most shared tracks", (*_PAGE, "time_range")),
    "track": Resource("tracks/{target}", "One track"),
    "track_stream": Resource("tracks/{target}/stream", "Playable link of a track", fixed=(("no_redirect", "true"),), savable=False),
    "track_related": Resource("tracks/{target}/related", "Related tracks", _PAGE),
    "track_remixes": Resource("tracks/{target}/remixes", "Remixes of a track", _PAGE),
    "track_remixing": Resource("tracks/{target}/remixing", "Tracks this track remixes", _PAGE),
    "playlists_trending": Resource("playlists/trending", "Trending playlists or albums", (*_PAGE, "time", "type")),
    "playlists_search": Resource("playlists/search", "Search playlists", _SEARCH, ("query",)),
    "playlists_new": Resource("playlists/new-releases", "New playlists or albums", (*_PAGE, "type")),
    "playlist": Resource("playlists/{target}", "One playlist or album"),
    "playlist_tracks": Resource("playlists/{target}/tracks", "Tracks of a playlist or album"),
    "artists_search": Resource("users/search", "Search artists", _SEARCH, ("query",)),
    "artists_top": Resource("users/top", "Top artists", _PAGE),
    "artists_top_genre": Resource("users/genre/top", "Top artists of a genre", (*_PAGE, "genre"), ("genre",)),
    "artist": Resource("users/{target}", "One artist"),
    "artist_by_handle": Resource("users/handle/{target}", "One artist by handle"),
    "artist_tracks": Resource("users/{target}/tracks", "Tracks of an artist", (*_PAGE, "sort")),
    "artist_albums": Resource("users/{target}/albums", "Albums of an artist", _PAGE),
    "artist_playlists": Resource("users/{target}/playlists", "Playlists of an artist", _PAGE),
    "artist_related": Resource("users/{target}/related", "Related artists", _PAGE),
    "artist_tags": Resource("users/{target}/tags", "Tags of an artist", ("limit",)),
    "search": Resource("search/full", "Search everything", (*_SEARCH, "kind"), ("query",)),
    "search_autocomplete": Resource("search/autocomplete", "Search suggestions", (*_SEARCH, "kind"), ("query",)),
    "search_tags": Resource("search/tags", "Search by tag", (*_SEARCH, "kind"), ("query",)),
    "genres_popular": Resource("genres/popular", "Popular genres", _PAGE),
}

CHOICES = {
    "time": TIMES, "time_range": ("week", "month", "allTime"), "sort_method": SORTS, "kind": SEARCH_KINDS,
    "type": LIST_TYPES, "sort": ("date", "plays"),
}

# Audius's main genres (live /genres/popular, 2026-12-23). They only decide which lists are always kept fresh.
MAIN_GENRES = (
    "Electronic", "Hip-Hop/Rap", "Metal", "Rock", "Alternative", "Experimental", "Pop", "Soundtrack", "Ambient", "Podcasts",
    "Folk", "R&B/Soul", "Classical", "Punk", "World", "Latin", "Jazz", "Acoustic", "Audiobooks", "Reggae", "Country",
    "Spoken Word", "Funk", "Devotional", "Blues", "Comedy", "Kids",
)
# Kept and refreshed whether or not a user asked: exactly these parameters, so the app must send no `limit` or `offset`.
FIXED_LIST = (
    ("tracks_trending", ()),
    *(("tracks_trending", (("time", period),)) for period in TIMES),
    *(("tracks_trending", (("genre", genre),)) for genre in MAIN_GENRES),
    ("tracks_underground", ()),
    ("playlists_trending", ()),
    ("playlists_trending", (("type", "album"),)),
    ("artists_top", ()),
    ("genres_popular", ()),
)


class InvalidRequest(Exception):
    """A request we refuse before calling Audius."""


class UpstreamRejected(Exception):
    """Audius says the request itself is wrong (`kind`: a key of NEGATIVE_TTL). Nothing to serve stale."""

    def __init__(self, kind):
        super().__init__(kind)
        self.kind = kind


class UpstreamError(Exception):
    """Audius cannot answer now: budget used up, calls paused, unreachable, timed out or failed."""

    def __init__(self, message, timeout=False, retry_after=30, budget_used=False):
        super().__init__(message)
        self.timeout = timeout
        self.retry_after = retry_after
        self.budget_used = budget_used      # our own budget or an Audius 429 (HTTP 503), not an Audius failure


@dataclass(frozen=True)
class Query:
    """One validated request: resource name, id or handle from the path, sorted parameters."""

    name: str
    target: str = ""
    params: tuple = ()

    @property
    def resource(self):
        return RESOURCES[self.name]

    @property
    def key(self):
        return hashlib.sha256(f"{self.name}/{self.target}?{urlencode(self.params)}".encode()).hexdigest()


@dataclass(frozen=True)
class Result:
    data: object
    as_of: str
    stale: bool


# ─── settings ───────────────────────────────────────────────────────────────

def _int_setting(name, default):
    return int(getattr(settings, name, default))


def _api_key():
    return cfg("VDM00138_AUDIUS_API_KEY", project_key="VDM00138", default="") or ""


def storage_enabled():
    return bool(getattr(settings, "VDM00138_STORE_RESPONSES", False))


# ─── validation ─────────────────────────────────────────────────────────────

def _parse_value(name, value):
    if name in CHOICES:
        if value not in CHOICES[name]:
            raise InvalidRequest(f"{name} must be one of: {', '.join(CHOICES[name])}.")
        return value
    if name in ("limit", "offset"):
        if not NUMBER_RE.fullmatch(value):
            raise InvalidRequest(f"{name} must be a whole number.")
        number = int(value)
        if name == "limit" and not 1 <= number <= MAX_LIMIT:
            raise InvalidRequest(f"limit must be between 1 and {MAX_LIMIT}.")
        return str(number)
    if name == "ids":
        ids = sorted(set(value.split(",")))
        if len(ids) > MAX_IDS or not all(ID_RE.fullmatch(one) for one in ids):
            raise InvalidRequest(f"ids must be 1 to {MAX_IDS} comma-separated Audius ids.")
        return ",".join(ids)
    value = value.strip()
    if not 1 <= len(value) <= MAX_TEXT or not value.isprintable() or BROKEN_TEXT in value:
        raise InvalidRequest(f"{name} must be 1 to {MAX_TEXT} printable characters.")
    return value


def parse(name, target, query_params):
    """Validate one app request -> Query. Unknown and repeated parameters are refused, never passed on."""
    resource = RESOURCES[name]
    if "{target}" in resource.path and not (HANDLE_RE if name == "artist_by_handle" else ID_RE).fullmatch(target):
        raise InvalidRequest("Invalid id in the path.")
    params = []
    for param, values in query_params.lists():
        if param not in resource.params:
            raise InvalidRequest(f"Unknown parameter: {param[:MAX_TEXT]}.")
        if len(values) != 1:
            raise InvalidRequest(f"{param} may be sent only once.")
        params.append((param, _parse_value(param, values[0])))
    missing = set(resource.required) - {param for param, _ in params}
    if missing:
        raise InvalidRequest(f"{sorted(missing)[0]} is required.")
    return Query(name, target, tuple(sorted(params)))


# ─── Audius call ────────────────────────────────────────────────────────────

def _upstream_params(query):
    pairs = list(query.resource.fixed)
    for name, value in query.params:
        pairs.extend(("id", one) for one in value.split(",")) if name == "ids" else pairs.append((name, value))
    return pairs


def _read_body(response, deadline, service):
    """The body, or an UpstreamError at `deadline`. read1() returns whatever has arrived, so a server that sends a few bytes at
    a time cannot hold the request (iter_content() would wait for a full chunk), and no single wait is longer than what is left."""
    body = bytearray()
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            raise UpstreamError(f"{service} answered too slowly", timeout=True)
        sock = getattr(response.raw.connection, "sock", None)   # None when the server closes the connection after the answer
        if sock is not None:
            sock.settimeout(left)
        piece = response.raw.read1(64 * 1024, decode_content=True)
        if not piece:
            return bytes(body)
        body.extend(piece)
        if len(body) > MAX_BODY_BYTES:
            raise UpstreamError(f"{service} answer is too large")


def http_get(url, params, headers, seconds, service="Audius"):
    """One GET bounded in size and in time -> (status, headers, body). `seconds` is the limit of the whole call: connecting,
    waiting and reading share it. Every network failure is an UpstreamError without the URL."""
    deadline = time.monotonic() + seconds
    try:
        with requests.get(
            url, params=params, headers=headers, timeout=Timeout(total=seconds, connect=CONNECT_TIMEOUT), stream=True,
            allow_redirects=False,
        ) as response:
            return response.status_code, response.headers, _read_body(response, deadline, service)
    except (requests.Timeout, ReadTimeoutError):
        raise UpstreamError(f"{service} timed out", timeout=True)
    except (requests.RequestException, HTTPError) as exc:       # HTTPError: urllib3's own, while the body is read
        raise UpstreamError(f"{service} unreachable ({type(exc).__name__})")


def _raise_for_status(status, headers, name):
    if status == 200:
        return
    if status == 429:
        used_up = headers.get("X-RateLimit-Remaining-Month") == "0"
        seconds = MONTH_USED_UP_PAUSE if used_up else 1
        budget.pause(seconds)
        raise UpstreamError(f"Audius answered HTTP 429 (30-day limit: {used_up})", retry_after=seconds, budget_used=True)
    if status == 403 and name == "track_stream":
        raise UpstreamRejected("not_streamable")
    if status == 404:
        raise UpstreamRejected("not_found")
    if status == 400:
        raise UpstreamRejected("invalid_request")
    raise UpstreamError(f"Audius answered HTTP {status}")


def _data(query, body):
    """The checked `data` of an Audius answer: a link for the stream route, else a list or an object. Anything else must
    neither reach the app nor replace a good saved copy."""
    try:
        data = json.loads(body)["data"]
    except (ValueError, KeyError, TypeError, RecursionError):
        raise UpstreamError("Audius answered with an unexpected body")
    if data is None:
        raise UpstreamRejected("not_found")
    if query.name == "track_stream":
        valid = isinstance(data, str) and data.startswith("https://")
    else:
        valid = isinstance(data, (list, dict))
    if not valid:
        raise UpstreamError("Audius answered with an unexpected kind of data")
    return data


def _call(query):
    """One Audius request -> its `data`. The key never leaves this function."""
    api_key = _api_key()
    if not api_key:
        raise UpstreamError("VDM00138_AUDIUS_API_KEY is not configured")
    status, headers, body = http_get(
        BASE_URL + query.resource.path.format(target=query.target), _upstream_params(query),
        {"Authorization": f"Bearer {api_key}", "Accept": "application/json"},
        _int_setting("VDM00138_PROXY_TIMEOUT_SECONDS", 15),
    )
    _raise_for_status(status, headers, query.name)
    if "X-RateLimit-Limit-Month" not in headers and cache.add(CACHE_PREFIX + "key-warning", 1, timeout=3600):
        logger.warning("vdm00138: Audius did not recognise VDM00138_AUDIUS_API_KEY (no monthly limit in its answer)")
    return _data(query, body)


def fetch(query, kind=budget.USER, meter=None):
    """Ask Audius, inside the shared budget. `meter` (InstallMeter) charges the install and is refunded on a failure of
    ours or of Audius, but not on a refusal: endless wrong ids must not be free."""
    if meter:
        meter.reserve()
    try:
        if budget.paused():
            raise UpstreamError("Audius calls are paused", budget_used=True)
        refresh = kind == budget.REFRESH
        if not budget.take_slot(share=0.5 if refresh else 1.0, wait=10.0 if refresh else FALLBACK_GRACE_SECONDS):
            raise UpstreamError("per-second limit reached", retry_after=1, budget_used=True)
        if not budget.reserve(kind):
            raise UpstreamError("30-day call budget used up", retry_after=3600, budget_used=True)
        return _call(query)
    except UpstreamRejected:
        raise
    except Exception:
        if meter:
            meter.release()
        raise


# ─── cleaning and saved copy ────────────────────────────────────────────────

def clean(value, drop_links=False):
    """Copy of an Audius answer without wallet / balance fields and, for the saved copy, without signed media links.
    (`access.stream` is a true/false flag, not a link: only objects and nulls are links.)"""
    if isinstance(value, list):
        return [clean(item, drop_links) for item in value]
    if not isinstance(value, dict):
        return value
    return {
        key: clean(item, drop_links) for key, item in value.items()
        if key not in PRIVATE_FIELDS
        and not (drop_links and key in MEDIA_LINKS and (item is None or isinstance(item, dict)))
    }


def iso(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _saved(query, fresh_seconds=None):
    """The saved answer as a Result, or None (also when the database is unavailable). With `fresh_seconds` only an answer
    younger than that; without it any age, marked stale."""
    try:
        rows = VDM00138SavedAnswer.objects.filter(cache_key=query.key, fetched_at__isnull=False)
        if fresh_seconds is not None:
            rows = rows.filter(fetched_at__gt=timezone.now() - timedelta(seconds=fresh_seconds))
        row = rows.values_list("payload", "fetched_at").first()
    except DatabaseError:
        logger.exception("vdm00138: could not read a saved answer")
        return None
    return Result(row[0], iso(row[1]), fresh_seconds is None) if row else None


def drop_oldest(before=None):
    """Delete up to DROP_ROWS saved answers, the longest unchecked first (only those older than `before`, when given) and
    never the fixed list. Returns how many."""
    rows = VDM00138SavedAnswer.objects.filter(pinned=False)
    if before:
        rows = rows.filter(checked_at__lt=before)
    oldest = list(rows.order_by("checked_at").values_list("id", flat=True)[:DROP_ROWS])
    return VDM00138SavedAnswer.objects.filter(id__in=oldest).delete()[0] if oldest else 0


def _make_room():
    """Keep the table under MAX_SAVED_ROWS. The count is reused for COUNT_SECONDS, and one caller at a time deletes."""
    count_key = CACHE_PREFIX + "rows"
    rows = cache.get(count_key)
    if rows is None:
        rows = VDM00138SavedAnswer.objects.count()
        cache.set(count_key, rows, timeout=COUNT_SECONDS)
    if rows >= MAX_SAVED_ROWS and cache.add(CACHE_PREFIX + "rows-lock", 1, timeout=30):
        try:
            logger.info("vdm00138: the saved-answers table is full, dropped %s old answers", drop_oldest())
        finally:
            cache.delete(count_key)
            cache.delete(CACHE_PREFIX + "rows-lock")


def save(query, data, asked=1):
    """Keep one answer (`asked` = user requests it stands for, 0 for the refresh job). Bounded in size and in rows;
    a failure is logged and never reaches the user. Returns whether there is a saved copy now."""
    payload = clean(data, drop_links=True)
    if len(json.dumps(payload)) > MAX_SAVED_BYTES:
        logger.warning("vdm00138: answer too large to save (%s)", query.name)
        return False
    now = timezone.now()
    fields = {"payload": payload, "fetched_at": now, "checked_at": now}
    try:
        if VDM00138SavedAnswer.objects.filter(cache_key=query.key).update(hits=F("hits") + asked, **fields):
            return True
        _make_room()
        VDM00138SavedAnswer.objects.create(
            cache_key=query.key, resource=query.name, target=query.target, params=[list(p) for p in query.params],
            hits=asked, **fields)
    except IntegrityError:
        logger.info("vdm00138: another request saved the same answer first")
    except DatabaseError:
        logger.exception("vdm00138: could not save an answer")
        return False
    return True


# ─── refusals and single-flight ─────────────────────────────────────────────

def _raise_known_refusal(query):
    kind = cache.get(CACHE_PREFIX + "refused:" + query.key)
    if kind:
        raise UpstreamRejected(kind)


def _ask(query, ask):
    try:
        return ask()
    except UpstreamRejected as exc:
        cache.set(CACHE_PREFIX + "refused:" + query.key, exc.kind, timeout=NEGATIVE_TTL[exc.kind])
        raise


def _live(query, ask):
    return Result(clean(_ask(query, ask)), iso(timezone.now()), False)


def _live_and_save(query, ask):
    data = _ask(query, ask)
    if not save(query, data):       # tell the waiters: no saved copy will come
        cache.set(CACHE_PREFIX + "unsaved:" + query.key, 1, timeout=FAILURE_SECONDS)
    return Result(clean(data), iso(timezone.now()), False)


def _raise_shared_failure(query):
    failure = cache.get(CACHE_PREFIX + "failed:" + query.key)
    if failure:
        raise UpstreamError(**failure)


def _share_failure(query, exc):
    cache.set(CACHE_PREFIX + "failed:" + query.key, {
        "message": str(exc), "timeout": exc.timeout, "retry_after": exc.retry_after, "budget_used": exc.budget_used,
    }, timeout=FAILURE_SECONDS)


def _single_flight(query, ask, fresh_seconds):
    """One caller asks the provider; identical callers arriving together wait for its saved answer.

    A waiter takes the stale copy after FALLBACK_GRACE_SECONDS when there is one, gets the owner's failure or refusal when
    there is one, and never starts a call of its own while the owner is still running. When the answer could not be saved the
    waiters stop queueing and ask at the same time, each inside its own limits."""
    lock = CACHE_PREFIX + "lock:" + query.key
    lock_seconds = _int_setting("VDM00138_PROXY_TIMEOUT_SECONDS", 15) + 10      # one whole call, the wait for a slot, saving
    started = time.monotonic()
    while True:
        if cache.add(lock, 1, timeout=lock_seconds):
            try:
                return _saved(query, fresh_seconds) or _live_and_save(query, ask)
            except UpstreamError as exc:
                _share_failure(query, exc)
                raise
            finally:
                cache.delete(lock)
        time.sleep(0.1)
        found = _saved(query, fresh_seconds)
        if found:
            return found
        _raise_known_refusal(query)
        _raise_shared_failure(query)
        if cache.get(CACHE_PREFIX + "unsaved:" + query.key):
            return _live(query, ask)
        waited = time.monotonic() - started
        if waited >= FALLBACK_GRACE_SECONDS:
            stale = _saved(query)
            if stale:
                return stale
        if waited >= lock_seconds:
            raise UpstreamError("another request for this data is still running", retry_after=5)


def serve(query, meter):
    """Answer one app request for Audius data."""
    return answer(query, lambda: fetch(query, meter=meter), _int_setting("VDM00138_FRESH_SECONDS", 3600),
                  savable=query.resource.savable)


def answer(query, ask, fresh_seconds, savable=True):
    """Fresh saved copy, else the provider (`ask`), else the last saved copy marked stale."""
    _raise_known_refusal(query)
    if not (storage_enabled() and savable):
        return _live(query, ask)
    fresh = _saved(query, fresh_seconds)
    if fresh:
        return fresh
    try:
        return _single_flight(query, ask, fresh_seconds)
    except UpstreamError as exc:
        stale = _saved(query)
        if stale is None:
            raise
        logger.info("vdm00138: serving a saved answer (%s)", exc)
        return stale

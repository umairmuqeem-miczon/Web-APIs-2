"""
VDM00138: lyrics of one song from LRCLIB (https://lrclib.net, free, no key).

LRCLIB answers a search with a list of records. We pick one, by the first rule that matches:
    1. song name, artist and time        2. song name and time        3. song name only
Names are compared without case and punctuation; times match within DURATION_TOLERANCE seconds.

An answer is saved like an Audius one (vdm00138_audius.answer) and reused for FRESH_SECONDS, so a song costs LRCLIB one lookup.
After PAUSE_AFTER failures in a row, or a 429, LRCLIB is left alone for PAUSE_SECONDS: users get the saved copy or an
immediate 503 instead of everybody waiting for the time limit.

At most two searches: with the artist first, and by song name only when that did not give a full match (LRCLIB returns no
more than 20 records, so for a common title the right artist is often missing from the second list).
"""

import json
import re
import time
import unicodedata

from django.conf import settings
from django.core.cache import cache

from .vdm00138_audius import (
    BROKEN_TEXT, LYRICS, InvalidRequest, Query, UpstreamError, UpstreamRejected, answer, http_get,
)

SEARCH_URL = "https://lrclib.net/api/search"
SERVICE = "LRCLIB"
USER_AGENT = "MusicAppServer/1.0"           # LRCLIB asks every client to send one
DURATION_TOLERANCE = 3                      # seconds
MAX_DURATION = 3600                         # LRCLIB's own limit
NUMBER_RE = re.compile(r"[0-9]{1,4}(\.[0-9]{1,6})?")
FRESH_SECONDS = 7 * 86400                   # as the songs of a country list: once a week
PAUSE_AFTER = 3
PAUSE_SECONDS = 30                          # the Retry-After of every provider failure
_PAUSE_KEY = "vdm00138:lrclib:pause"
_FAILED_KEY = "vdm00138:lrclib:failed"
FIELDS = ("id", "trackName", "artistName", "albumName", "duration", "instrumental", "plainLyrics", "syncedLyrics")
PARAMETERS = ("track_name", "artist_name", "duration")


def parse(query_params):
    """Validate one app request -> (track_name, artist_name, duration). Only the song name is required.

    The names have no length limit of their own: a real title can be long, and the web server already bounds the URL."""
    values = {}
    for name, given in query_params.lists():
        if name not in PARAMETERS:
            raise InvalidRequest(f"Unknown parameter: {name[:50]}.")
        if len(given) != 1:
            raise InvalidRequest(f"{name} may be sent only once.")
        values[name] = given[0].strip()
    for name in ("track_name", "artist_name"):
        if name in values and (not values[name].isprintable() or BROKEN_TEXT in values[name]):
            raise InvalidRequest(f"{name} must be printable text.")
    if not values.get("track_name"):
        raise InvalidRequest("track_name is required.")
    duration = None
    if "duration" in values:
        if not NUMBER_RE.fullmatch(values["duration"]) or not 1 <= float(values["duration"]) <= MAX_DURATION:
            raise InvalidRequest(f"duration must be 1 to {MAX_DURATION} seconds.")
        duration = float(values["duration"])
    return values["track_name"], values.get("artist_name", ""), duration


def _same_form(text):
    """Text without case, punctuation and extra spaces. Combining marks stay: they are vowels in Hindi, Urdu or Bangla."""
    folded = unicodedata.normalize("NFKC", str(text or "")).casefold()
    words = "".join(char if unicodedata.category(char)[0] in "LMN" else " " for char in folded).split()
    return " ".join(words) or folded.strip()


def _count_failure(refused):
    """One more failure in a row; enough of them, or a 429 (`refused`), pause all LRCLIB calls."""
    try:
        failures = 1 if cache.add(_FAILED_KEY, 1, timeout=PAUSE_SECONDS) else cache.incr(_FAILED_KEY)
    except ValueError:              # the counter expired between the two calls
        failures = 1
    if refused or failures >= PAUSE_AFTER:
        cache.set(_PAUSE_KEY, 1, timeout=PAUSE_SECONDS)


def _search(deadline, **params):
    if cache.get(_PAUSE_KEY):
        raise UpstreamError(f"{SERVICE} calls are paused", retry_after=PAUSE_SECONDS, budget_used=True)
    try:
        records = _ask_lrclib(deadline, params)
    except UpstreamError as exc:
        _count_failure(refused=exc.budget_used)
        raise
    cache.delete(_FAILED_KEY)
    return records


def _ask_lrclib(deadline, params):
    left = deadline - time.monotonic()
    if left <= 0:
        raise UpstreamError(f"{SERVICE} answered too slowly", timeout=True)
    status, _, body = http_get(SEARCH_URL, params, {"User-Agent": USER_AGENT, "Accept": "application/json"}, left, SERVICE)
    if status == 429:
        raise UpstreamError(f"{SERVICE} answered HTTP 429", budget_used=True)
    if status != 200:
        raise UpstreamError(f"{SERVICE} answered HTTP {status}")
    try:
        records = json.loads(body)
    except (ValueError, RecursionError):
        raise UpstreamError(f"{SERVICE} answered with an unexpected body")
    if not isinstance(records, list):
        raise UpstreamError(f"{SERVICE} answered with an unexpected kind of data")
    return [record for record in records if isinstance(record, dict)]


def _time_gap(record, duration):
    length = record.get("duration")
    if duration is None or not isinstance(length, (int, float)):
        return float("inf")
    return abs(length - duration)


def _best(records, track_name, artist_name, duration):
    """(rule, record) of the best record, or (0, None). The lower the rule number, the better the match."""
    title, artist = _same_form(track_name), _same_form(artist_name)
    ranked = []
    for position, record in enumerate(records):
        has_lyrics = record.get("plainLyrics") or record.get("syncedLyrics") or record.get("instrumental")
        if not has_lyrics or _same_form(record.get("trackName")) != title:
            continue
        same_artist = bool(artist) and _same_form(record.get("artistName")) == artist
        gap = _time_gap(record, duration)
        same_time = gap <= DURATION_TOLERANCE
        rule = 1 if same_artist and same_time else 2 if same_time else 3
        # Inside one rule: the right artist, then lyrics with times, then the closest length, then LRCLIB's own order.
        ranked.append((rule, not same_artist, not record.get("syncedLyrics"), gap, position, record))
    if not ranked:
        return 0, None
    best = min(ranked, key=lambda entry: entry[:5])
    return best[0], best[5]


def find(track_name, artist_name="", duration=None):
    """The lyrics record for this song. UpstreamRejected("not_found") when LRCLIB has no song of this name."""
    deadline = time.monotonic() + int(getattr(settings, "VDM00138_PROXY_TIMEOUT_SECONDS", 15))
    records = _search(deadline, track_name=track_name, artist_name=artist_name) if artist_name else []
    rule, record = _best(records, track_name, artist_name, duration)
    if rule != 1:
        records += _search(deadline, track_name=track_name)
        _, record = _best(records, track_name, artist_name, duration)
    if record is None:
        raise UpstreamRejected("not_found")
    return {field: record.get(field) for field in FIELDS}


def serve(track_name, artist_name="", duration=None):
    """The answer to one app request: the saved lyrics of this song, else LRCLIB."""
    query = Query(LYRICS, params=(
        ("artist_name", " ".join(artist_name.casefold().split())), ("duration", "" if duration is None else f"{duration:g}"),
        ("track_name", " ".join(track_name.casefold().split()))))
    return answer(query, lambda: find(track_name, artist_name, duration), FRESH_SECONDS)

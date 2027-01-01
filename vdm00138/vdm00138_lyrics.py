"""
VDM00138: lyrics of one song from LRCLIB (https://lrclib.net, free, no key).

LRCLIB answers a search with a list of records. We pick one, by the first rule that matches:
    1. song name, artist and time    2. song name and artist    3. song name and time    4. song name only
Names are compared without case and punctuation; times match within DURATION_TOLERANCE seconds; in a joint credit ("A, B feat. C")
every name counts. When no title is the song name, a search by its words accepts a title that stands inside it ("Singer - Song").

`confident` tells the app whether to trust the match: the artist matches, or enough records agree (_is_agreed).

An answer is saved like an Audius one (vdm00138_audius.answer) and reused for FRESH_SECONDS, so a song costs LRCLIB one lookup.
After PAUSE_AFTER failures in a row, or a 429, LRCLIB is left alone for PAUSE_SECONDS: users get the saved copy or an
immediate 503 instead of everybody waiting for the time limit.

At most three searches inside one time limit: with the artist, by song name when that did not find the artist (LRCLIB returns no
more than 20 records, so for a common title the right artist is often missing from this list), and by words when no title fits.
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
AGREED_SECONDS = 2                          # with AGREED_RECORDS: the app team's rule for `confident`
AGREED_RECORDS = 3
MAX_DURATION = 3600                         # LRCLIB's own limit
NUMBER_RE = re.compile(r"[0-9]{1,4}(\.[0-9]{1,6})?")
CREDIT_RE = re.compile(r"[,/&;+]|\b(?:feat|ft|featuring|and)\b", re.IGNORECASE)
RULES_VERSION = "2"                         # raise it when the choice or the fields change: answers saved before are not used again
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


def _credit(artist_name):
    """An artist credit as (the whole credit, the names in it): "A, B feat. C" -> ("a b feat c", {that, "a", "b", "c"})."""
    text = str(artist_name or "")
    whole = _same_form(text)
    return whole, {whole, *map(_same_form, CREDIT_RE.split(text))} - {""}


def _same_artist(first, second):
    """Whether two credits are the same, or one of them is a name inside the other."""
    return first[0] in second[1] or second[0] in first[1]


def _has_words(text, words):
    return f" {words} " in f" {text} "


def _best(records, track_name, artist_name, duration, by_words=False):
    """(the best record, whether its artist matches), or (None, False).

    With `by_words` a record fits when its full title stands inside the song name we were sent; its artist matches also when it
    stands in the rest of that name ("Singer - Song")."""
    sent, artist = _same_form(track_name), _credit(artist_name)
    ranked = []
    for position, record in enumerate(records):
        has_lyrics = record.get("plainLyrics") or record.get("syncedLyrics") or record.get("instrumental")
        title = _same_form(record.get("trackName"))
        if not has_lyrics or not title or not (title == sent or by_words and _has_words(sent, title)):
            continue
        credit = _credit(record.get("artistName"))
        rest = f" {sent} ".replace(f" {title} ", " ", 1).strip()
        artist_matches = _same_artist(credit, artist) or any(_has_words(rest, name) for name in credit[1])
        gap = _time_gap(record, duration)
        # The artist, the longest title, the time, then lyrics with times, the closest length and LRCLIB's own order.
        ranked.append((not artist_matches, -len(title), gap > DURATION_TOLERANCE, not record.get("syncedLyrics"), gap, position))
    if not ranked:
        return None, False
    best = min(ranked)
    return records[best[-1]], not best[0]


def _is_agreed(record, records, duration):
    """Whether enough records back a match whose artist is not the one we were sent (often the name of the uploader)."""
    if _time_gap(record, duration) > AGREED_SECONDS:
        return False
    title, credit = _same_form(record.get("trackName")), _credit(record.get("artistName"))
    same_title = [other for other in {other.get("id"): other for other in records}.values()     # two searches can overlap
                  if _same_form(other.get("trackName")) == title]
    agreeing = sum(_time_gap(other, duration) <= AGREED_SECONDS or _same_artist(_credit(other.get("artistName")), credit)
                   for other in same_title)
    return len(same_title) >= AGREED_RECORDS and agreeing * 2 >= len(same_title)


def find(track_name, artist_name="", duration=None):
    """The lyrics record for this song. UpstreamRejected("not_found") when LRCLIB has no song of this name."""
    deadline = time.monotonic() + int(getattr(settings, "VDM00138_PROXY_TIMEOUT_SECONDS", 15))
    records = _search(deadline, track_name=track_name, artist_name=artist_name) if artist_name else []
    record, artist_matches = _best(records, track_name, artist_name, duration)
    if not artist_matches:
        records += _search(deadline, track_name=track_name)
        record, artist_matches = _best(records, track_name, artist_name, duration)
    if record is None:
        records = _search(deadline, q=_same_form(track_name))
        record, artist_matches = _best(records, track_name, artist_name, duration, by_words=True)
    if record is None:
        raise UpstreamRejected("not_found")
    return {**{field: record.get(field) for field in FIELDS},
            "confident": artist_matches or _is_agreed(record, records, duration)}


def serve(track_name, artist_name="", duration=None):
    """The answer to one app request: the saved lyrics of this song, else LRCLIB."""
    query = Query(LYRICS, params=(
        ("rules", RULES_VERSION),
        ("artist_name", " ".join(artist_name.casefold().split())), ("duration", "" if duration is None else f"{duration:g}"),
        ("track_name", " ".join(track_name.casefold().split()))))
    return answer(query, lambda: find(track_name, artist_name, duration), FRESH_SECONDS)

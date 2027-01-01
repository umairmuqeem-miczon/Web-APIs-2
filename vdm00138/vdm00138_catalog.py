"""
VDM00138: trending and latest songs of the user's own country and the countries that share its taste (REGION_GROUPS).

Audius cannot filter by country, so we keep the artists whose country we know and their songs:

    import   `import_vdm00138_artists` asks Audius for its top artists once. The country comes from the location the artist
             typed, looked up in data/vdm00138_locations.json (written once by Claude: location text -> country code). An
             artist with no location, or one that is not clearly in one country, is not kept: nothing is guessed.
    refresh  the weekly run (vdm00138_refresh.py) asks for the songs of each artist, one call per artist.
    serve    COUNTRY_LISTS answer from these tables: songs of the user's country and of the countries grouped with it in
             REGION_GROUPS, however few. An unknown country, or one whose group has no songs yet, gives the global Audius list.

Audius has no trending score per country, so trending means most played. Needs VDM00138_STORE_RESPONSES.
"""

import json
import logging
from datetime import timedelta, timezone as dt_timezone
from functools import lru_cache
from pathlib import Path

from django.conf import settings
from django.db import DatabaseError, transaction
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from . import vdm00138_audius as audius
from . import vdm00138_budget as budget
from .models import VDM00138Artist, VDM00138Track

logger = logging.getLogger(__name__)

# Resource -> order of its country list. Search and every other route stay global.
COUNTRY_LISTS = {"tracks_trending": "-play_count", "tracks_latest": "-released_at"}

# Countries whose audiences share a taste: a user is served the combined lists of every country in their group (curated
# clusters, owner decision 2027-01-01). Grouping is symmetric — everyone in a cluster sees everyone else in it — and a
# country in no cluster is served its own songs only. Edit a cluster to change who shares with whom; nothing else changes
# (the app keeps calling the same routes). Search and every other route stay global regardless.
REGION_GROUPS = (
    frozenset({"IN", "PK"}),                                                                       # India <-> Pakistan only
    frozenset({"SA", "AE", "EG", "QA", "KW", "BH", "OM", "JO", "LB", "IQ", "SY", "YE", "PS",
               "MA", "DZ", "TN", "LY", "SD"}),                                                      # Arab / MENA
    frozenset({"MX", "ES", "AR", "CO", "CL", "PE", "VE", "EC", "BO", "PY", "UY", "GT", "HN",
               "SV", "NI", "CR", "PA", "DO", "PR"}),                                                # Latin America + Iberia
    frozenset({"US", "GB", "CA", "AU", "NZ", "IE"}),                                                # Anglosphere
    frozenset({"BR", "PT", "AO", "MZ"}),                                                            # Lusophone
)
_GROUP_BY_COUNTRY = {country: group for group in REGION_GROUPS for country in group}


def countries_for(country):
    """Every country whose songs a user in `country` is served: their whole group, or just themselves."""
    return sorted(_GROUP_BY_COUNTRY.get(country, {country}))

# How deep the import reads (about 770 calls, once). Measured on 2027-01-01: the 50,000th artist has 12 followers, and the lists
# hold 99 artists from Pakistan and 130 from Bangladesh.
TOP_ARTISTS = 50000
GENRE_ARTISTS = 1000
ARTIST_FIELDS = ("id", "handle", "name", "location", "follower_count", "track_count", "is_deactivated")     # all the import needs
ARTIST_SHARE = 0.9          # of the weekly calls after the fixed list; the rest renews the answers users asked for most
SONGS_STALE_AFTER = timedelta(days=8)       # the weekly run, and a day for it to finish

LOCATIONS_FILE = Path(__file__).parent / "data" / "vdm00138_locations.json"


# ─── serving ────────────────────────────────────────────────────────────────

def serve(query, country):
    """The country list for this request, or None when the global list must be served."""
    order = COUNTRY_LISTS.get(query.name)
    if not order or not country or not audius.storage_enabled():
        return None
    params = dict(query.params)
    start = int(params.get("offset", 0))
    try:
        songs = VDM00138Track.objects.filter(country__in=countries_for(country))
        if "genre" in params:
            songs = songs.filter(genre=params["genre"])
        rows = list(songs.order_by(order, "-id").values_list("payload", "checked_at")[
            start:start + int(params.get("limit", audius.MAX_LIMIT))])
        if not rows and _still_loading(country):
            return None
    except DatabaseError:
        logger.exception("vdm00138: could not read the songs of a country")
        return None
    now = timezone.now()
    as_of = min((checked_at for _, checked_at in rows), default=now)
    return audius.Result([payload for payload, _ in rows], audius.iso(as_of), now - as_of > SONGS_STALE_AFTER)


def _still_loading(country):
    """True while an empty list only means the first refresh has not reached this country's group yet. Asked for empty lists only."""
    group = countries_for(country)
    if VDM00138Track.objects.filter(country__in=group).exists():
        return False
    return (VDM00138Artist.objects.filter(country__in=group, checked_at__isnull=True).exists()
            or not VDM00138Track.objects.exists())


# ─── artists and their country ──────────────────────────────────────────────

def artist_pages():
    """The Audius lists the import reads, as queries of one page each: the top artists overall, then of every main genre."""
    size = audius.MAX_LIMIT
    for start in range(0, TOP_ARTISTS, size):
        yield audius.Query("artists_top", params=(("limit", str(size)), ("offset", str(start))))
    for genre in audius.MAIN_GENRES:
        for start in range(0, GENRE_ARTISTS, size):
            yield audius.Query("artists_top_genre", params=(("genre", genre), ("limit", str(size)), ("offset", str(start))))


def same_place(location):
    """Location text as it is written in LOCATIONS_FILE."""
    return " ".join(str(location or "").casefold().split())


@lru_cache(maxsize=1)
def _locations():
    return json.loads(LOCATIONS_FILE.read_text(encoding="utf-8"))


def country_of_place(location):
    return _locations().get(same_place(location), "")


def artist_room():
    """How many artists one weekly run refreshes after the fixed list, at one call per artist."""
    calls = int(getattr(settings, "VDM00138_REFRESH_MAX_CALLS", 9000)) - len(audius.FIXED_LIST)
    return max(0, int(calls * ARTIST_SHARE))


def save_artists(users):
    """Keep the active artists that have songs and a known country, as many as one weekly run can refresh. Returns how many.

    The room is shared fairly: the most followed artist of every country first, then the second of every country, and so on,
    so that a small country keeps all its artists and only the largest ones are cut."""
    by_country = {}
    for user in users:
        if user.get("is_deactivated") or not user.get("track_count"):
            continue
        country = country_of_place(user.get("location"))
        if country:
            by_country.setdefault(country, []).append(user)
    ranked = []
    for country, artists in by_country.items():
        artists.sort(key=lambda user: -(user.get("follower_count") or 0))
        ranked.extend((rank, -(user.get("follower_count") or 0), user["id"], country, user)
                      for rank, user in enumerate(artists))
    ranked.sort(key=lambda entry: entry[:3])
    chosen = [
        VDM00138Artist(audius_id=user["id"], handle=user.get("handle") or "", name=user.get("name") or "",
                       location=user["location"], country=country)
        for _, _, _, country, user in ranked[:artist_room()]
    ]
    VDM00138Artist.objects.bulk_create(
        chosen, batch_size=1000, update_conflicts=True, unique_fields=["audius_id"],
        update_fields=["handle", "name", "location", "country"])
    return len(chosen)


# ─── songs of one artist ────────────────────────────────────────────────────

def _song(artist, item, now):
    """A VDM00138Track, or None for a song that cannot be played by everyone or belongs to somebody else."""
    if not isinstance(item, dict) or not item.get("id") or (item.get("user") or {}).get("id") != artist.audius_id:
        return None
    if item.get("is_unlisted") or item.get("is_delete") or not (item.get("access") or {}).get("stream"):
        return None
    released = parse_datetime(item.get("release_date") or item.get("created_at") or "")
    if released is None:
        return None
    if timezone.is_naive(released):
        released = released.replace(tzinfo=dt_timezone.utc)
    return VDM00138Track(
        audius_id=item["id"], artist=artist, country=artist.country, genre=item.get("genre") or "",
        play_count=item.get("play_count") or 0, released_at=released, payload=audius.clean(item, drop_links=True),
        checked_at=now)


def refresh_songs(artist):
    """Ask Audius for the newest songs of one artist (one call, its page limit) and replace what we have."""
    query = audius.Query("artist_tracks", artist.audius_id, (("limit", str(audius.MAX_LIMIT)), ("sort", "date")))
    now = timezone.now()
    songs = {song.audius_id: song for song in
             (_song(artist, item, now) for item in audius.fetch(query, kind=budget.REFRESH)) if song}
    try:
        with transaction.atomic():
            artist.tracks.exclude(audius_id__in=songs).delete()
            VDM00138Track.objects.bulk_create(
                songs.values(), update_conflicts=True, unique_fields=["audius_id"],
                update_fields=["artist", "country", "genre", "play_count", "released_at", "payload", "checked_at"])
    except DatabaseError:       # as audius.save(): one artist that cannot be saved must not look like an Audius outage
        logger.exception("vdm00138: could not save the songs of an artist")

"""
VDM00138 (Video Downloader App - Mesh, Android): Audius music through our server, secured with Google Play Integrity.

    POST /ai/138/attest          bootstrap: Play Integrity -> bearer token (vdm00138_attest_views.py)
    GET  /ai/138/<music path>    one route per entry of ROUTES; the resource, its parameters and Audius path are declared in
                                 vdm00138_audius.RESOURCES. Trending and latest tracks are those of the user's own country
                                 (vdm00138_geo.py, vdm00138_catalog.py)
    GET  /ai/138/lyrics          lyrics of one song from LRCLIB (vdm00138_lyrics.py)

Every music route needs the bearer token and a per-request signature (vdm00138_auth.py) and answers
{"data": <Audius `data`>, "as_of": <UTC time of the data>, "stale": <bool>}. Errors use our common shape
{"error": {"code", "type", "message"}}; Audius's own error texts never reach the app.
"""

import logging

from django.http import JsonResponse
from django.urls import path
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import OpenApiExample, OpenApiParameter, OpenApiResponse, extend_schema
from rest_framework.views import APIView

from . import vdm00138_audius as audius
from . import vdm00138_catalog as catalog
from . import vdm00138_geo as geo
from . import vdm00138_lyrics as lyrics
from .vdm00138_attest_views import SWAGGER_TAG, VDM00138AttestView
from .vdm00138_auth import (
    InstallMeter, VDM00138AuthError, VDM00138BearerAuthMixin, VDM00138JsonErrorsMixin, VDM00138RateLimited,
    check_minute_limit,
)
from .views import backend_error

logger = logging.getLogger(__name__)

# (path after /ai/138/, resource). Fixed paths come before the ones with an id.
ROUTES = (
    ("tracks", "tracks"),
    ("tracks/trending", "tracks_trending"),
    ("tracks/trending/underground", "tracks_underground"),
    ("tracks/search", "tracks_search"),
    ("tracks/recommended", "tracks_recommended"),
    ("tracks/latest", "tracks_latest"),
    ("tracks/most-shared", "tracks_most_shared"),
    ("tracks/<str:target>", "track"),
    ("tracks/<str:target>/stream", "track_stream"),
    ("tracks/<str:target>/related", "track_related"),
    ("tracks/<str:target>/remixes", "track_remixes"),
    ("tracks/<str:target>/remixing", "track_remixing"),
    ("playlists/trending", "playlists_trending"),
    ("playlists/search", "playlists_search"),
    ("playlists/new-releases", "playlists_new"),
    ("playlists/<str:target>", "playlist"),
    ("playlists/<str:target>/tracks", "playlist_tracks"),
    ("artists/search", "artists_search"),
    ("artists/top", "artists_top"),
    ("artists/top-by-genre", "artists_top_genre"),
    ("artists/handle/<str:target>", "artist_by_handle"),
    ("artists/<str:target>", "artist"),
    ("artists/<str:target>/tracks", "artist_tracks"),
    ("artists/<str:target>/albums", "artist_albums"),
    ("artists/<str:target>/playlists", "artist_playlists"),
    ("artists/<str:target>/related", "artist_related"),
    ("artists/<str:target>/tags", "artist_tags"),
    ("search", "search"),
    ("search/autocomplete", "search_autocomplete"),
    ("search/tags", "search_tags"),
    ("genres/popular", "genres_popular"),
)

_REFUSALS = {
    "not_found": (404, "Nothing found for this request."),
    "not_streamable": (404, "This track cannot be streamed."),
    "invalid_request": (400, "Missing or invalid parameters, or an unknown id."),
}


class VDM00138UnknownRouteView(APIView):
    """Any other path under /ai/138/ (typo, trailing slash, slash inside an id): JSON like every other error."""

    authentication_classes = []
    permission_classes = []
    schema = None

    def dispatch(self, request, *args, **kwargs):
        return backend_error(404, "unknown_route", "This endpoint does not exist.", 404)


class VDM00138ApiView(VDM00138BearerAuthMixin, VDM00138JsonErrorsMixin, APIView):
    """Bearer + signature first, then the per-minute limit, then the route's own validation. Every error of Audius or LRCLIB
    answers in our JSON shape."""

    def result(self, request, target):
        raise NotImplementedError

    def get(self, request, target=""):
        check_minute_limit(request)
        result = self.result(request, target)
        return JsonResponse({"data": result.data, "as_of": result.as_of, "stale": result.stale})

    def handle_exception(self, exc):
        if isinstance(exc, VDM00138AuthError):
            return backend_error(exc.status, "unauthorized", exc.message, exc.status)
        if isinstance(exc, VDM00138RateLimited):
            response = backend_error(429, "rate_limit_exceeded", str(exc), 429)
            response["Retry-After"] = str(exc.retry_after)
            return response
        if isinstance(exc, audius.InvalidRequest):
            return backend_error(400, "invalid_request", str(exc), 400)
        if isinstance(exc, audius.UpstreamRejected):
            status, message = _REFUSALS[exc.kind]
            return backend_error(status, exc.kind, message, status)
        if isinstance(exc, audius.UpstreamError):
            logger.warning("vdm00138 upstream error: %s", exc)  # our own text only, never the provider's
            status = 504 if exc.timeout else 503 if exc.budget_used else 502
            response = backend_error(status, "upstream_unavailable", "Music data is temporarily unavailable.", status)
            response["Retry-After"] = str(exc.retry_after)
            return response
        return super().handle_exception(exc)


class VDM00138MusicView(VDM00138ApiView):
    resource = None

    def result(self, request, target):
        query = audius.parse(self.resource, target, request.query_params)
        country = geo.country_of(request) if query.name in catalog.COUNTRY_LISTS else ""
        return catalog.serve(query, country) or audius.serve(query, InstallMeter(request))


# ─── Swagger ────────────────────────────────────────────────────────────────

_AUTH_PARAMETERS = [
    OpenApiParameter("Authorization", str, OpenApiParameter.HEADER, required=True,
                     description="`Bearer <access_token>` from POST /ai/138/attest."),
    OpenApiParameter("X-Sig-Timestamp", str, OpenApiParameter.HEADER, required=True,
                     description="Epoch seconds when the request is signed."),
    OpenApiParameter("X-Sig-Nonce", str, OpenApiParameter.HEADER, required=True,
                     description="Unique value per request (replay protection)."),
    OpenApiParameter("X-Signature", str, OpenApiParameter.HEADER, required=True,
                     description="HMAC-SHA256, keyed with the session_key, over method, path, raw query string, timestamp, "
                                 "nonce and SHA-256 of the body, joined by newlines."),
]
_PARAMETER_TEXT = {
    "limit": "1 to 100. Leave out for Audius's default.", "offset": "How many items to skip.",
    "query": "Search text, 1 to 50 characters.", "genre": "Genre name exactly as in /ai/138/genres/popular.",
    "ids": "1 to 50 comma-separated track ids.",
}
_RESPONSES = {
    200: OpenApiTypes.OBJECT,
    400: OpenApiResponse(OpenApiTypes.OBJECT, description="`invalid_request`: missing, unknown or invalid parameter, or unknown id."),
    401: OpenApiResponse(OpenApiTypes.OBJECT, description="`unauthorized`: bearer missing or expired, or wrong signature. Attest again and retry once."),
    403: OpenApiResponse(OpenApiTypes.OBJECT, description="`unauthorized`: access revoked."),
    404: OpenApiResponse(OpenApiTypes.OBJECT, description="`not_found`, or `not_streamable` for a track Audius does not let us play."),
    429: OpenApiResponse(OpenApiTypes.OBJECT, description="`rate_limit_exceeded`: per-minute or daily limit of this install. See Retry-After."),
    405: OpenApiResponse(OpenApiTypes.OBJECT, description="`method_not_allowed`: only GET is accepted."),
    500: OpenApiResponse(OpenApiTypes.OBJECT, description="`server_error`: unexpected error on our side."),
    502: OpenApiResponse(OpenApiTypes.OBJECT, description="`upstream_unavailable`: Audius failed and there is no saved copy."),
    503: OpenApiResponse(OpenApiTypes.OBJECT, description="`upstream_unavailable`: the shared Audius limit is used up and there is no saved copy. See Retry-After."),
    504: OpenApiResponse(OpenApiTypes.OBJECT, description="`upstream_unavailable`: Audius did not answer in time and there is no saved copy."),
}


def _error_example(name, status, error_type, message):
    return OpenApiExample(name, response_only=True, status_codes=[str(status)],
                          value={"error": {"code": status, "type": error_type, "message": message}})


_ERROR_EXAMPLES = [
    _error_example("Invalid parameter", 400, "invalid_request", "limit must be between 1 and 100."),
    _error_example("Missing or expired token", 401, "unauthorized", "Valid attestation token required"),
    _error_example("Not found", 404, "not_found", "Nothing found for this request."),
    _error_example("Daily limit", 429, "rate_limit_exceeded", "Daily limit reached. Please try again tomorrow."),
    _error_example("Audius limit used up, nothing saved", 503, "upstream_unavailable", "Music data is temporarily unavailable."),
]
_DESCRIPTION = (
    "Returns `{\"data\": ..., \"as_of\": ..., \"stale\": ...}`; `data` is Audius's own `data` without wallet and balance fields. "
    "`stale: true` means Audius could not be asked and this is our saved copy; `as_of` says how old it is. "
)
_LINKS_NOTE = (
    "`stream`, `download` and `preview` links are present only in a live answer: when `stream` is missing, call "
    "`/ai/138/tracks/{id}/stream`."
)
_COUNTRY_NOTE = (
    " The list holds songs of artists from the user's own country and from the countries that share its music taste "
    "(e.g. India and Pakistan see each other's), which the server finds from the IP address: nothing to send. It can be "
    "short or empty. When the country is unknown, the global Audius list is returned. For a country list trending means "
    "most played, and `time` has no effect. `stale: true` means the songs missed their weekly refresh."
)
_STREAM_NOTE = "`data` is a short-lived signed link to the audio. Never store it. This answer is never a saved copy."
_SAMPLES = {
    "track_stream": "https://<audius node>/tracks/cidstream/<cid>?signature=<signature>",
    "genres_popular": [{"name": "Electronic", "count": 388049}],
}


def _parameters(name):
    resource = audius.RESOURCES[name]
    listed = [
        OpenApiParameter(
            param, int if param in ("limit", "offset") else str, OpenApiParameter.QUERY, required=param in resource.required,
            enum=audius.CHOICES.get(param), description=_PARAMETER_TEXT.get(param, ""))
        for param in resource.params
    ]
    if "{target}" in resource.path:
        listed.append(OpenApiParameter("target", str, OpenApiParameter.PATH,
                                       description="Artist handle." if name == "artist_by_handle" else "Audius id."))
    return listed + _AUTH_PARAMETERS


def _music_view(name):
    """The view of one resource, documented from its declaration."""
    resource = audius.RESOURCES[name]
    sample = {"data": _SAMPLES.get(name, [{"id": "Zp6ZvE7", "title": "..."}]), "as_of": "2026-12-23T10:00:00Z", "stale": False}

    class MusicView(VDM00138MusicView):
        @extend_schema(
            tags=[SWAGGER_TAG], operation_id=f"vdm00138_{name}", summary=resource.summary,
            description=_DESCRIPTION + (_STREAM_NOTE if name == "track_stream" else _LINKS_NOTE)
            + (_COUNTRY_NOTE if name in catalog.COUNTRY_LISTS else ""),
            parameters=_parameters(name), responses=_RESPONSES,
            examples=[OpenApiExample("Success", response_only=True, status_codes=["200"], value=sample), *_ERROR_EXAMPLES],
        )
        def get(self, request, target=""):
            return super().get(request, target)

    MusicView.resource = name
    return MusicView


_LYRICS_SAMPLE = {
    "id": 1, "trackName": "Song", "artistName": "Artist", "albumName": "Album", "duration": 215.0, "instrumental": False,
    "plainLyrics": "...", "syncedLyrics": "[00:12.40] ...", "confident": True,
}


class VDM00138LyricsView(VDM00138ApiView):
    def result(self, request, target):
        return lyrics.serve(*lyrics.parse(request.query_params))

    @extend_schema(
        tags=[SWAGGER_TAG], operation_id="vdm00138_lyrics", summary="Lyrics of a song",
        description=(
            "Lyrics from LRCLIB for one song. The record is chosen by the first rule that matches: song name + artist + time, "
            "then song name + artist, song name + time, song name only. Times match within 3 seconds. When no title is the song "
            "name, a title that stands inside it is accepted (`Singer - Song`). `confident: true` means the artist matches, or "
            "the title and the time (within 2 seconds) match and at least half of the records with this title (3 or more) agree; "
            "`false` means the lyrics may belong to another song. `syncedLyrics` (LRC format) and `plainLyrics` can be null; an "
            "instrumental song has `instrumental: true`. 404 when no song fits the name. "
            "`stale: true` means LRCLIB could not be asked and this is our older saved copy. Does not count against the daily limit."
        ),
        parameters=[
            OpenApiParameter("track_name", str, OpenApiParameter.QUERY, required=True, description="Song name (Audius `title`)."),
            OpenApiParameter("artist_name", str, OpenApiParameter.QUERY, description="Artist name (Audius `user.name`)."),
            OpenApiParameter("duration", float, OpenApiParameter.QUERY, description="Length in seconds, 1 to 3600 (Audius `duration`)."),
            *_AUTH_PARAMETERS,
        ],
        responses=_RESPONSES,
        examples=[
            OpenApiExample("Success", response_only=True, status_codes=["200"],
                           value={"data": _LYRICS_SAMPLE, "as_of": "2027-01-01T10:00:00Z", "stale": False}),
            *_ERROR_EXAMPLES,
        ],
    )
    def get(self, request, target=""):
        return super().get(request, target)


urlpatterns = [path("ai/138/attest", VDM00138AttestView.as_view(), name="vdm00138-attest")] + [
    path(f"ai/138/{route}", _music_view(name).as_view(), name=f"vdm00138-{name.replace('_', '-')}")
    for route, name in ROUTES
] + [
    path("ai/138/lyrics", VDM00138LyricsView.as_view(), name="vdm00138-lyrics"),
    path("ai/138/<path:rest>", VDM00138UnknownRouteView.as_view(), name="vdm00138-unknown"),
]

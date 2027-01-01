"""
VDM00138: the country of an app user, from the client IP and MaxMind's GeoLite2-Country file (VDM00138_GEOIP_DB_PATH).

The lookup is local: no network call. It never fails a request: with no file, an unreadable file, a private address or an
address the file does not know, the country is "" and the caller serves the global lists. A VPN user gets the country of
the VPN.
"""

import logging
import os
import threading

import geoip2.database
from django.conf import settings
from django.core.cache import cache
from geoip2.errors import AddressNotFoundError
from maxminddb import InvalidDatabaseError

from core.abuse_guard import _client_ip

logger = logging.getLogger(__name__)

_WARNING_KEY = "vdm00138:geo:warning"
_WARNING_SECONDS = 3600

_lock = threading.Lock()
_opened = (None, None)              # ((path, modified time), reader) of this process


def _reader():
    """The open GeoLite2 file, opened once per process and again only when the file on disk is replaced."""
    global _opened
    path = getattr(settings, "VDM00138_GEOIP_DB_PATH", "")
    version = (path, os.stat(path).st_mtime_ns)
    if _opened[0] != version:
        with _lock:
            if _opened[0] != version:
                # The old reader is not closed here: another thread may still be using it.
                _opened = (version, geoip2.database.Reader(path))
    return _opened[1]


def country_of(request):
    """Two-letter country code of this request ("PK"), or "" when it is unknown."""
    try:
        return _reader().country(_client_ip(request)).country.iso_code or ""
    except (AddressNotFoundError, ValueError):          # private, unknown or malformed address
        return ""
    except (OSError, InvalidDatabaseError, TypeError) as exc:       # no file, broken file, another kind of GeoLite2 file
        _warn(exc)
        return ""


def _warn(exc):
    if cache.add(_WARNING_KEY, 1, timeout=_WARNING_SECONDS):
        logger.error("vdm00138: the GeoLite2 file cannot be used, every user gets the global lists (%s)", type(exc).__name__)

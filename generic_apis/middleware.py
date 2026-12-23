"""WebSocket authentication middleware (HMAC-SHA256 Authorization header, same contract as the HTTP API)."""

import logging

from channels.middleware import BaseMiddleware
from django.conf import settings

from core.utils import verify_hmac_authorization


logger = logging.getLogger(__name__)


# Cache namespace for WebSocket nonces. Shared with the HTTP API ("api_nonce")
# so a captured nonce can't be replayed across transports.
WS_NONCE_CACHE_PREFIX = "api_nonce"


class HMACAuthMiddleware(BaseMiddleware):
    """
    HMAC-SHA256 authentication for WebSocket connections.

    Reuses the same Authorization header format and verification logic as the
    HTTP API. The client (e.g. the Android OkHttp / WebSocket builder) sends:

        Authorization: HMAC-SHA256 <key_id>:<timestamp>:<nonce>:<signature>

    on the WebSocket handshake. On failure the connection is closed with
    code 4003.

    Credentials are read from settings by name at call time (so overrides in
    tests take effect). Defaults to the shared API_HMAC_* pair; a route
    with dedicated credentials passes its own setting names.
    """

    def __init__(self, inner, key_id_setting="API_HMAC_KEY_ID", secret_setting="API_HMAC_SECRET"):
        super().__init__(inner)
        self.key_id_setting = key_id_setting
        self.secret_setting = secret_setting

    async def __call__(self, scope, receive, send):
        headers = dict(scope.get("headers", []))
        auth_header = headers.get(b'authorization', b'').decode('utf-8', errors='ignore')

        if verify_hmac_authorization(
            auth_header,
            getattr(settings, self.key_id_setting, ""),
            getattr(settings, self.secret_setting, ""),
            cache_prefix=WS_NONCE_CACHE_PREFIX,
        ):
            logger.info("WebSocket HMAC authentication successful")
            return await super().__call__(scope, receive, send)

        logger.warning("WebSocket HMAC authentication failed")
        await send({"type": "websocket.close", "code": 4003})

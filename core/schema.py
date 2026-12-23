"""
drf-spectacular schema extensions.

Registers a proper OpenAPI security scheme for the project's HMAC-SHA256
auth (core.utils.HMACAuthMixin) so Swagger UI shows the correct
"Authorization" header format instead of the global ApiKeyAuth/BearerAuth
default, which does not describe how these endpoints are actually secured.

Importing this module (see core/urls.py) is what makes drf-spectacular
discover the extension below -- it self-registers via
OpenApiAuthenticationExtension's metaclass when the class is defined.
"""

from drf_spectacular.extensions import OpenApiAuthenticationExtension


class HMACAuthenticationScheme(OpenApiAuthenticationExtension):
    target_class = 'core.utils.HMACSchemeMarker'
    name = 'HmacAuth'

    def get_security_definition(self, auto_schema):
        return {
            'type': 'apiKey',
            'in': 'header',
            'name': 'Authorization',
            'description': (
                'HMAC-SHA256 request signing.\n\n'
                'Format: `HMAC-SHA256 <keyId>:<unixSeconds>:<nonce>:<hexSignature>`\n\n'
                '`hexSignature = HMAC_SHA256(secret, "<keyId>:<unixSeconds>:<nonce>")`, '
                'lowercase hex. Timestamps are valid for 5 minutes.\n\n'
                'Generate a fresh value with: `python manage.py gen_hmac_header` -- '
                'then click Authorize (top right) and paste the full line in.'
            ),
        }

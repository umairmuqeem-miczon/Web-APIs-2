"""
Keystore device-signature auth for the redeem-code endpoints.

`KeystoreAuthMixin` verifies the Android Keystore device signature (device_auth/authentication.py) of the view's
`project` before the view runs, and turns a failure into the standard 401 envelope. There is no HMAC and no user login: the
signature proves the request comes from an enrolled, genuine install of THAT project's app.
"""

from rest_framework.views import APIView

from redeem_codes.device_auth.authentication import (
    DeviceAuthFailed,
    authenticate_device,
    device_auth_error_response,
)


class KeystoreAuthMixin:
    authentication_classes = []
    permission_classes = []
    project = None  # set by the view factories (views/*.py)

    def initial(self, request, *args, **kwargs):
        # Device first: an unsigned request is rejected before any other work happens.
        request.redeem_device = authenticate_device(request, self.project)
        request.redeem_project = self.project
        APIView.initial(self, request, *args, **kwargs)

    def handle_exception(self, exc):
        if isinstance(exc, DeviceAuthFailed):
            return device_auth_error_response(exc)
        return super().handle_exception(exc)

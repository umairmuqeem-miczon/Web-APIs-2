"""
Dynamic redeem endpoints for TaskZone-managed projects, served under one shared
prefix instead of one hard-coded set per project:

    POST /api/promo/<slug>/auth/challenge   (unsigned, IP-throttled)
    POST /api/promo/<slug>/auth/enroll      (unsigned, IP-throttled)
    POST /api/promo/<slug>/redeem           (device-signed)
    GET  /api/promo/<slug>/status           (device-signed)

The project is resolved from ``<slug>`` at request time (404 if unknown/inactive)
and handed to the exact same engine functions the static projects use, so the
request/response contract, keystore auth and brute-force limiter are identical.
"""
from django.http import Http404
from rest_framework import status as drf_status
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from redeem_codes.auth import KeystoreAuthMixin
from redeem_codes.device_auth import attestation, services
from redeem_codes.device_auth.throttling import throttles_for
from redeem_codes.managed import load_managed_project
from redeem_codes.serializers.device import (
    ChallengeResponseSerializer,
    EnrollRequestSerializer,
    EnrollResponseSerializer,
)
from redeem_codes.views.device import _client_ip
from redeem_codes.views.redeem import redeem_code, redeem_status


class _ResolveManagedMixin:
    """Resolve ``self.project`` from the URL slug before any auth/throttle runs."""

    def initial(self, request, *args, **kwargs):
        project = load_managed_project(kwargs.get("slug"))
        if project is None:
            raise Http404("Unknown promo project.")
        self.project = project
        super().initial(request, *args, **kwargs)


class ManagedRedeemView(_ResolveManagedMixin, KeystoreAuthMixin, APIView):
    def post(self, request, slug):
        response = redeem_code(self.project, request)
        # On a successful redeem, run any registered project hook (no-op unless a
        # project registered one — e.g. Genora writes a reviewer-access grant).
        # Never let a hook affect the redeem response.
        if getattr(response, "status_code", None) == 200:
            from redeem_codes.hooks import fire_redeem_success
            fire_redeem_success(self.project, request)
        return response


class ManagedStatusView(_ResolveManagedMixin, KeystoreAuthMixin, APIView):
    def get(self, request, slug):
        return redeem_status(self.project)


class _ManagedDeviceView(_ResolveManagedMixin, APIView):
    authentication_classes = []
    permission_classes = [AllowAny]
    throttle_index = 0  # 0 = challenge throttle, 1 = enroll throttle

    def get_throttles(self):
        project = getattr(self, "project", None)
        if project is None:
            return []
        return [throttles_for(project)[self.throttle_index]()]


class ManagedChallengeView(_ManagedDeviceView):
    throttle_index = 0

    def post(self, request, slug):
        challenge_b64, ttl = services.issue_challenge(self.project, client_ip=_client_ip(request))
        data = {"challenge": challenge_b64, "expires_in": ttl, "algorithm": "ES256", "curve": "P-256"}
        return Response(ChallengeResponseSerializer(data).data)


class ManagedEnrollView(_ManagedDeviceView):
    throttle_index = 1

    def post(self, request, slug):
        serializer = EnrollRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        vd = serializer.validated_data
        try:
            device = services.enroll_device(
                self.project,
                certificates_b64=vd["certificates"],
                challenge_b64=vd["challenge"],
                client_info=vd.get("client_info") or {},
                client_ip=_client_ip(request),
            )
        except attestation.AttestationError as exc:
            return Response({"detail": str(exc)}, status=drf_status.HTTP_400_BAD_REQUEST)

        body = {
            "device_id": str(device.id),
            "attestation_verified": device.attestation_verified,
            "hardware_backed": device.hardware_backed,
            "security_level": device.security_level,
            "status": device.status,
        }
        return Response(EnrollResponseSerializer(body).data, status=drf_status.HTTP_201_CREATED)

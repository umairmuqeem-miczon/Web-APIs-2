"""
Device enrollment (bootstrap) endpoints of a project. Unsigned by definition — a device has no key registered yet — so they
are throttled by IP instead.

    POST /api/<slug>/auth/challenge   → one-time attestation challenge
    POST /api/<slug>/auth/enroll      → submit the attestation chain, get device_id

`make_device_views(project)` builds the two view classes of one project (own tag, own throttles, own challenge table scope).
"""

from __future__ import annotations

from drf_spectacular.utils import OpenApiResponse, extend_schema
from rest_framework import status
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from redeem_codes.device_auth import attestation, services
from redeem_codes.device_auth.throttling import throttles_for
from redeem_codes.serializers.device import (
    ChallengeResponseSerializer,
    EnrollRequestSerializer,
    EnrollResponseSerializer,
)


def _client_ip(request) -> str:
    """Best-effort client IP for logging/throttling only — never for auth."""
    xff = request.META.get("HTTP_X_FORWARDED_FOR")
    if xff:
        return xff.split(",")[0].strip()[:64]
    return (request.META.get("REMOTE_ADDR") or "")[:64]


def make_device_views(project):
    challenge_throttle, enroll_throttle = throttles_for(project)

    class ChallengeView(APIView):
        authentication_classes = []
        permission_classes = [AllowAny]
        throttle_classes = [challenge_throttle]

        @extend_schema(
            tags=[project.id],
            summary="Request an enrollment challenge",
            description="Returns a one-time challenge to embed in the hardware "
            "key's attestation certificate (setAttestationChallenge). Single use, "
            "short lived, valid only for this app.",
            request=None,
            responses={200: ChallengeResponseSerializer},
        )
        def post(self, request):
            challenge_b64, ttl = services.issue_challenge(project, client_ip=_client_ip(request))
            data = {"challenge": challenge_b64, "expires_in": ttl, "algorithm": "ES256", "curve": "P-256"}
            return Response(ChallengeResponseSerializer(data).data)

    class EnrollView(APIView):
        authentication_classes = []
        permission_classes = [AllowAny]
        throttle_classes = [enroll_throttle]

        @extend_schema(
            tags=[project.id],
            summary="Enroll a device",
            description="Submit the attestation certificate chain (leaf first). "
            "The server validates it to a pinned Google hardware root, checks the "
            "challenge, and registers the device's public key for this app, returning a device_id.",
            request=EnrollRequestSerializer,
            responses={
                201: EnrollResponseSerializer,
                400: OpenApiResponse(description="Invalid attestation or challenge"),
            },
        )
        def post(self, request):
            serializer = EnrollRequestSerializer(data=request.data)
            serializer.is_valid(raise_exception=True)
            vd = serializer.validated_data
            try:
                device = services.enroll_device(
                    project,
                    certificates_b64=vd["certificates"],
                    challenge_b64=vd["challenge"],
                    client_info=vd.get("client_info") or {},
                    client_ip=_client_ip(request),
                )
            except attestation.AttestationError as exc:
                return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

            body = {
                "device_id": str(device.id),
                "attestation_verified": device.attestation_verified,
                "hardware_backed": device.hardware_backed,
                "security_level": device.security_level,
                "status": device.status,
            }
            return Response(EnrollResponseSerializer(body).data, status=status.HTTP_201_CREATED)

    ChallengeView.__name__ = ChallengeView.__qualname__ = f"{project.id}ChallengeView"
    EnrollView.__name__ = EnrollView.__qualname__ = f"{project.id}EnrollView"
    return ChallengeView, EnrollView

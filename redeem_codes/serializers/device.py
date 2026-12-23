"""Request/response serializers for the device enrollment endpoints."""

from drf_spectacular.utils import extend_schema_serializer
from rest_framework import serializers


@extend_schema_serializer(component_name="RedeemChallengeResponse")
class ChallengeResponseSerializer(serializers.Serializer):
    challenge = serializers.CharField(
        help_text="Base64 of 32 random bytes. Decode to raw bytes and pass to "
        "KeyGenParameterSpec.Builder.setAttestationChallenge(). Echo this exact "
        "Base64 string back in the enroll request.",
    )
    expires_in = serializers.IntegerField(help_text="Seconds until the challenge expires.")
    algorithm = serializers.CharField(default="ES256")
    curve = serializers.CharField(default="P-256")


@extend_schema_serializer(component_name="RedeemEnrollRequest")
class EnrollRequestSerializer(serializers.Serializer):
    challenge = serializers.CharField(
        max_length=128, help_text="The Base64 challenge returned by /auth/challenge."
    )
    certificates = serializers.ListField(
        child=serializers.CharField(max_length=8192),
        allow_empty=False,
        help_text="Attestation certificate chain, leaf first, each cert Base64 "
        "(standard, not PEM) of its DER bytes.",
    )
    client_info = serializers.DictField(
        required=False,
        default=dict,
        help_text="Optional, untrusted device metadata (model, os, app version).",
    )

    def validate_certificates(self, value):
        if len(value) < 2:
            raise serializers.ValidationError(
                "Provide the full chain (leaf through Google root): at least 2 certs."
            )
        if len(value) > 10:
            raise serializers.ValidationError("Too many certificates in chain.")
        return value

    def validate_client_info(self, value):
        # Untrusted analytics blob: keep it small so it can't bloat the table.
        import json

        if len(json.dumps(value)) > 2048:
            raise serializers.ValidationError("client_info is too large.")
        return value


@extend_schema_serializer(component_name="RedeemEnrollResponse")
class EnrollResponseSerializer(serializers.Serializer):
    device_id = serializers.UUIDField()
    attestation_verified = serializers.BooleanField()
    hardware_backed = serializers.BooleanField()
    security_level = serializers.CharField()
    status = serializers.CharField()

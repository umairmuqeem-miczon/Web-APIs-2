"""
Routes for TaskZone-managed redeem projects: one shared dynamic prefix plus the
internal sync endpoint. Mounted in core/urls.py BEFORE the catch-all includes.
"""
from django.urls import path

from redeem_codes.views.internal import PromoUpsertView
from redeem_codes.views.managed import (
    ManagedChallengeView,
    ManagedEnrollView,
    ManagedRedeemView,
    ManagedStatusView,
)

urlpatterns = [
    path("api/promo/<slug:slug>/auth/challenge", ManagedChallengeView.as_view(), name="promo-auth-challenge"),
    path("api/promo/<slug:slug>/auth/enroll", ManagedEnrollView.as_view(), name="promo-auth-enroll"),
    path("api/promo/<slug:slug>/redeem", ManagedRedeemView.as_view(), name="promo-redeem"),
    path("api/promo/<slug:slug>/status", ManagedStatusView.as_view(), name="promo-status"),
    path("api/_internal/promo/upsert", PromoUpsertView.as_view(), name="promo-internal-upsert"),
]

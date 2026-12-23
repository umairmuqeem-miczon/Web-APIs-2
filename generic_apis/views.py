from django.http import HttpResponse
from drf_spectacular.utils import extend_schema
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny


@extend_schema(
    description="Health check endpoint",
    responses={200: None}
)
@api_view(['GET'])
@permission_classes([AllowAny])
def health_check(request):
    return HttpResponse("OK", status=200)

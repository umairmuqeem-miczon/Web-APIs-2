import os
from django.core.asgi import get_asgi_application
from channels.routing import ProtocolTypeRouter, URLRouter

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'core.settings')
django_asgi_app = get_asgi_application()

# Imported after Django setup
from generic_apis import routing
from generic_apis.middleware import HMACAuthMiddleware

application = ProtocolTypeRouter({
    "http": django_asgi_app,
    "websocket": HMACAuthMiddleware(URLRouter(routing.websocket_urlpatterns)),
})

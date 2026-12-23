import os
import multiprocessing

# Bind to port (default 8000)
port = int(os.environ.get("PORT", 8000))
bind = f"0.0.0.0:{port}"

# Number of workers (2-4 per CPU core)
workers = multiprocessing.cpu_count() * 2 + 1

# Worker class.
# `core.asgi:application` is an ASGI app (channels mounts WebSocket
# routes on it), so we use UvicornWorker — gunicorn supervises the
# process, uvicorn runs the ASGI event loop. gevent would have to swap
# to core.wsgi:application and would break async views; UvicornWorker
# handles sync + async + WebSocket-aware Django code uniformly.
worker_class = "uvicorn.workers.UvicornWorker"

# Timeout settings.
#
# `timeout` is the per-worker "still alive" deadline enforced by the
# gunicorn arbiter. Under UvicornWorker the worker re-arms this every
# second as long as its event loop is running, so true async views
# (and sync views Django runs in a thread pool) won't trip it. Sync
# code that accidentally blocks the event loop WILL.
#
# 130 s is the value this file originally shipped with — wide enough
# for OpenAI image generation and quiet SSE streams, tight enough that
# a hung worker bounces in ~2 minutes instead of monopolising the pool
# for 10+ minutes. Any endpoint that legitimately needs longer should
# be moved to a background job (Celery / dramatiq) rather than holding
# an HTTP worker open. Override via GUNICORN_TIMEOUT per environment.
timeout = int(os.environ.get("GUNICORN_TIMEOUT", 130))

# Keep client SSE connections alive between app pings.
keepalive = int(os.environ.get("GUNICORN_KEEPALIVE", 30))

# Max requests per worker to prevent memory leaks
max_requests = 1000
max_requests_jitter = 50

# Logging
loglevel = "info"
accesslog = "-"
errorlog = "-"

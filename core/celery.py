"""Celery application. Broker: Redis. Workers and the beat scheduler run as their own services in docker-compose.yml."""

import os

from celery import Celery

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'core.settings')

app = Celery('web_apis2')
app.config_from_object('django.conf:settings', namespace='CELERY')
app.autodiscover_tasks()

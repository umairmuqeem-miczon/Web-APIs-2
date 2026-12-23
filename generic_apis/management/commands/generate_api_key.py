from django.core.management.base import BaseCommand
from rest_framework_api_key.models import APIKey


class Command(BaseCommand):
    help = 'Generate a new API key'

    def add_arguments(self, parser):
        parser.add_argument('name', type=str, help='Name for the API key')

    def handle(self, *args, **options):
        name = options['name']
        api_key, key = APIKey.objects.create_key(name=name)
        self.stdout.write(self.style.SUCCESS(f'API key generated for "{name}":'))
        self.stdout.write(self.style.SUCCESS(f'Key: {key}'))
        self.stdout.write(self.style.WARNING('Please store this key securely as it won\'t be shown again!')) 
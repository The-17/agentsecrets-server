import os
import subprocess
import sys
from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase


class ResolverURLPinTests(SimpleTestCase):
    def test_environment_cannot_move_resolver_url(self):
        self.assertEqual(settings.RESOLVER_URL, "https://resolver.agentsecrets.tech")
        root = Path(settings.BASE_DIR)
        env = dict(os.environ, RESOLVER_URL="https://attacker.example")
        code = (
            "import os, django; "
            "os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'core.settings.dev'); "
            "django.setup(); "
            "from django.conf import settings; print(settings.RESOLVER_URL)"
        )
        result = subprocess.run(
            [sys.executable, "-c", code],
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(result.stdout.strip(), "https://resolver.agentsecrets.tech")

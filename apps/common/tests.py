from unittest.mock import AsyncMock, MagicMock, patch
from django.db import OperationalError
from django.test import TestCase, override_settings
from django.core.cache import cache

class StatusEndpointTests(TestCase):
    def setUp(self):
        super().setUp()
        cache.clear()

    def test_status_endpoint_success(self):
        """
        Verify status endpoint returns 200 OK and all components are healthy.
        """
        response = self.client.get("/api/status/")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        
        self.assertEqual(data["status"], "healthy")
        self.assertIn("timestamp", data)
        self.assertIn("uptime_seconds", data)
        
        components = data["components"]
        self.assertEqual(components["database"]["status"], "healthy")
        self.assertEqual(components["database"]["read_ok"], True)
        self.assertEqual(components["database"]["write_ok"], True)
        
        self.assertEqual(components["functional_checks"]["status"], "healthy")
        self.assertNotIn("error", components["functional_checks"]["details"])
        
        self.assertEqual(components["cache"]["status"], "healthy")
        self.assertEqual(components["encryption"]["status"], "healthy")
        self.assertEqual(components["filesystem"]["status"], "healthy")
        
        self.assertIn("system", data)
        self.assertIn("django_version", data["system"])
        self.assertIn("python_version", data["system"])

    def test_status_health_alias(self):
        """
        Verify status/health/ alias returns the same healthy structure.
        """
        response = self.client.get("/api/status/health/")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["status"], "healthy")

    @patch(
        "apps.common.views.HealthSelector.get_system_status",
        new_callable=AsyncMock,
    )
    def test_root_health_alias(self, mock_status):
        """
        Verify the root /health probe used by the published CLI resolves.
        """
        mock_status.return_value = (200, {"status": "healthy"})
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["status"], "healthy")
        mock_status.assert_awaited_once_with(fresh=False)

    @patch(
        "apps.common.views.HealthSelector.get_system_status",
        new_callable=AsyncMock,
    )
    def test_root_health_alias_with_trailing_slash(self, mock_status):
        """
        Verify /health/ works for proxies that append a trailing slash.
        """
        mock_status.return_value = (200, {"status": "healthy"})
        response = self.client.get("/health/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "healthy")

    @override_settings(OPAQUE_SIDECAR_URL="", OPAQUE_SIDECAR_TOKEN="")
    def test_status_reports_unconfigured_opaque_without_failing_healthcheck(self):
        """A Docker deploy with no OPAQUE env vars still serves the API, but
        signup and login return 503. That state must be visible on /status/
        instead of surfacing only when a user tries to log in."""
        response = self.client.get("/api/status/")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["status"], "healthy")

        opaque = data["components"]["opaque"]
        self.assertFalse(opaque["configured"])
        self.assertIn("503", opaque["impact"])
        self.assertIn("OPAQUE_SERVER_KEY_MATERIAL", opaque["impact"])

    @override_settings(
        OPAQUE_SIDECAR_URL="http://127.0.0.1:8790",
        OPAQUE_SIDECAR_TOKEN="test-token",
    )
    def test_status_reports_configured_opaque(self):
        response = self.client.get("/api/status/")
        self.assertEqual(response.status_code, 200)
        opaque = response.json()["components"]["opaque"]
        self.assertTrue(opaque["configured"])
        self.assertNotIn("impact", opaque)
        self.assertNotIn("test-token", str(opaque))

    @patch("django.db.connection.cursor")
    def test_status_database_failure(self, mock_cursor):
        """
        Verify status endpoint returns 503 if the database is offline or fails to query.
        """
        mock_cursor.side_effect = Exception("Connection refused")
        response = self.client.get("/api/status/")
        self.assertEqual(response.status_code, 503)
        data = response.json()
        
        self.assertEqual(data["status"], "unhealthy")
        self.assertEqual(data["components"]["database"]["status"], "unhealthy")
        self.assertEqual(data["components"]["database"]["read_ok"], False)
        self.assertEqual(data["components"]["database"]["write_ok"], False)
        self.assertIn("Connection refused", data["components"]["database"]["details"]["error"])
        
        # Functional checks should also be unhealthy because DB was down
        self.assertEqual(data["components"]["functional_checks"]["status"], "unhealthy")

    @patch("django.core.cache.cache.set")
    def test_status_cache_failure(self, mock_cache_set):
        """
        Verify status endpoint returns 503 if cache set raises an exception.
        """
        mock_cache_set.side_effect = Exception("Cache timeout")
        response = self.client.get("/api/status/")
        self.assertEqual(response.status_code, 503)
        data = response.json()
        
        self.assertEqual(data["status"], "unhealthy")
        self.assertEqual(data["components"]["cache"]["status"], "unhealthy")
        self.assertIn("Cache timeout", data["components"]["cache"]["details"]["error"])

    @patch("apps.common.services.encryption.EncryptionService.encrypt")
    def test_status_encryption_failure(self, mock_encrypt):
        """
        Verify status endpoint returns 503 if encryption service fails.
        """
        mock_encrypt.side_effect = Exception("Encryption key corrupted")
        response = self.client.get("/api/status/")
        self.assertEqual(response.status_code, 503)
        data = response.json()
        
        self.assertEqual(data["status"], "unhealthy")
        self.assertEqual(data["components"]["encryption"]["status"], "unhealthy")
        self.assertIn("Encryption key corrupted", data["components"]["encryption"]["details"]["error"])

    @patch("shutil.disk_usage")
    def test_status_filesystem_failure(self, mock_disk_usage):
        """
        Verify status endpoint handles filesystem/disk usage failure.
        """
        mock_disk_usage.side_effect = Exception("Disk read error")
        response = self.client.get("/api/status/")
        self.assertEqual(response.status_code, 503)
        data = response.json()
        
        self.assertEqual(data["status"], "unhealthy")
        self.assertEqual(data["components"]["filesystem"]["status"], "unhealthy")
        self.assertIn("Disk read error", data["components"]["filesystem"]["details"]["error"])


class LivenessEndpointTests(TestCase):
    """The container probe must be cheap and read-only.

    /api/status/health/ proves every subsystem works by creating and deleting
    users, workspaces, invites, secrets, agents and tokens. That is right for an
    operator and wrong for a probe that fires every 30 seconds, so the Dockerfile
    HEALTHCHECK points at /api/status/live/ instead. These tests hold that line.
    """

    @patch(
        "apps.common.services.health.SystemHealthService.diagnose_system",
        side_effect=AssertionError("liveness must not run the deep diagnostic"),
    )
    def test_live_never_runs_the_mutating_pipeline(self, mock_diagnose):
        response = self.client.get("/api/status/live/")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"status": "ok"})
        mock_diagnose.assert_not_called()

    def test_live_writes_nothing(self):
        from apps.accounts.models import User

        before = User.objects.count()
        response = self.client.get("/api/status/live/")
        after = User.objects.count()

        self.assertEqual(response.status_code, 200)
        self.assertEqual(before, after)

    def test_live_reports_503_when_the_database_is_unreachable(self):
        broken = MagicMock()
        broken.cursor.side_effect = OperationalError("connection refused")

        with patch("apps.common.views.connection", broken):
            response = self.client.get("/api/status/live/")

        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json(), {"status": "unavailable"})

    def test_deep_diagnostic_cache_outlives_the_probe_interval(self):
        """A 30s probe must hit the cache, not re-run the write pipeline.

        The cache is per process, so with N workers the pipeline can still run N
        times per interval. 60s is the floor that makes the interval achievable.
        """
        from apps.common.selectors import HealthSelector

        self.assertGreaterEqual(HealthSelector.CACHE_TIMEOUT_SECONDS, 30)


"""Phase 1 smoke tests for Flask app factory, routes, and configuration."""

import unittest
from app import create_app


class Phase1Tests(unittest.TestCase):
    """Verify Phase 1 baseline Flask setup."""

    def setUp(self):
        self.app = create_app("testing")
        self.client = self.app.test_client()

    def test_app_factory_initializes(self):
        self.assertIsNotNone(self.app)
        self.assertTrue(self.app.config["TESTING"])
        self.assertTrue(self.app.config["SESSION_COOKIE_HTTPONLY"])
        self.assertEqual(self.app.config["SESSION_COOKIE_SAMESITE"], "Lax")

    def test_landing_page_accessible(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Zero-Trust Secure File Sharing", response.data)

    def test_health_check_endpoint(self):
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["phase"], 1)

    def test_security_headers_present(self):
        response = self.client.get("/health")
        self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(response.headers.get("X-Frame-Options"), "DENY")


if __name__ == "__main__":
    unittest.main()

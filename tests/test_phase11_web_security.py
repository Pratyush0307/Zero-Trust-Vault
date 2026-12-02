"""Phase 11 OWASP & web security tests (XSS, SQLi, open redirect, headers, traversal)."""

import io
import os
import re
import shutil
import tempfile
import unittest
from unittest.mock import patch

from app import create_app
from app.extensions import db, limiter
from app.security.crypto import generate_kek_base64

VALID_PDF = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n%%EOF\n"


class Phase11WebSecurityTests(unittest.TestCase):
    """Verify OWASP web security controls across headers, redirects, XSS, SQLi, and paths."""

    def setUp(self):
        self.temp_storage = tempfile.mkdtemp(prefix="sfs_p11_web_")
        self.env_patcher = patch.dict(
            os.environ,
            {"KEK_BASE64": generate_kek_base64(), "KEK_VERSION": "1"},
        )
        self.env_patcher.start()

        self.app = create_app("testing")
        self.app.config["PRIVATE_STORAGE_PATH"] = self.temp_storage
        self.app.config["STORAGE_DIR"] = self.temp_storage
        self.app.config["LOGIN_RATE_LIMIT"] = "100 per minute"
        self.app.config["REGISTER_RATE_LIMIT"] = "100 per minute"
        self.app.config["UPLOAD_RATE_LIMIT"] = "100 per minute"

        with self.app.app_context():
            db.create_all()
        limiter.reset()
        self.client = self.app.test_client()

    def tearDown(self):
        limiter.reset()
        with self.app.app_context():
            db.session.remove()
            db.drop_all()
        self.env_patcher.stop()
        shutil.rmtree(self.temp_storage, ignore_errors=True)

    def _get_csrf(self, path: str) -> str:
        resp = self.client.get(path)
        m = re.search(rb'name="csrf_token"[^>]*value="([^"]+)"', resp.data)
        self.assertIsNotNone(m)
        return m.group(1).decode("utf-8")

    def test_security_headers_and_csp_present(self):
        resp = self.client.get("/")
        self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(resp.headers.get("Referrer-Policy"), "strict-origin-when-cross-origin")
        csp = resp.headers.get("Content-Security-Policy", "")
        self.assertIn("default-src 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertIn("object-src 'none'", csp)

    def test_open_redirect_blocked_on_login(self):
        tok = self._get_csrf("/register")
        self.client.post(
            "/register",
            data={
                "csrf_token": tok,
                "username": "alice",
                "email": "alice@example.com",
                "full_name": "Alice",
                "password": "StrongPass!123",
                "confirm_password": "StrongPass!123",
            },
        )

        for evil_next in ("https://evil.com", "//evil.com", "/\\evil.com"):
            tok = self._get_csrf("/login")
            r = self.client.post(
                f"/login?next={evil_next}",
                data={
                    "csrf_token": tok,
                    "identifier": "alice",
                    "password": "StrongPass!123",
                },
                follow_redirects=False,
            )
            self.assertEqual(r.status_code, 302)
            self.assertIn("/dashboard", r.location)
            self.assertNotIn("evil.com", r.location)
            # Logout for next iteration
            ltok = self._get_csrf("/dashboard")
            self.client.post("/logout", data={"csrf_token": ltok})

    def test_xss_escaping_and_sqli_resistance(self):
        # Register with XSS payload in full_name
        tok = self._get_csrf("/register")
        self.client.post(
            "/register",
            data={
                "csrf_token": tok,
                "username": "xsstest",
                "email": "xss@example.com",
                "full_name": "<script>alert(1)</script>",
                "password": "StrongPass!123",
                "confirm_password": "StrongPass!123",
            },
        )
        tok = self._get_csrf("/login")
        self.client.post(
            "/login",
            data={"csrf_token": tok, "identifier": "xsstest", "password": "StrongPass!123"},
        )

        r_dash = self.client.get("/dashboard")
        self.assertEqual(r_dash.status_code, 200)
        self.assertNotIn(b"<script>alert(1)</script>", r_dash.data)
        self.assertIn(b"&lt;script&gt;alert(1)&lt;/script&gt;", r_dash.data)

        # SQLi payloads in file search and recipient search must not error or dump rows
        r_sqli = self.client.get("/files?q=' OR '1'='1")
        self.assertEqual(r_sqli.status_code, 200)
        r_rec = self.client.get("/sharing/users/search?q=' OR 1=1 --")
        self.assertEqual(r_rec.status_code, 200)
        self.assertEqual(r_rec.get_json()["users"], [])

        # Path traversal in file UUID route returns 404
        self.assertEqual(self.client.get("/files/..%2F..%2Fetc%2Fpasswd/details").status_code, 404)
        self.assertEqual(self.client.get("/files/..%2F..%2Fetc%2Fpasswd/download").status_code, 404)

        # Direct static access to encrypted storage is 404
        self.assertEqual(self.client.get("/static/encrypted_storage/test.enc").status_code, 404)


if __name__ == "__main__":
    unittest.main()

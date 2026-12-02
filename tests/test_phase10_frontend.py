"""Phase 10 tests for frontend rendering, integration, role-based UI, and privacy."""

import io
import os
import re
import shutil
import tempfile
import unittest
from unittest.mock import patch

from app import create_app
from app.extensions import db, limiter
from app.models import User
from app.security.crypto import generate_kek_base64

VALID_PDF = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n%%EOF\n"


class Phase10FrontendTests(unittest.TestCase):
    """Verify full frontend integration, dark SaaS templates, RBAC UI, and privacy."""

    def setUp(self):
        self.temp_storage = tempfile.mkdtemp(prefix="sfs_p10_")
        self.env_patcher = patch.dict(
            os.environ,
            {"KEK_BASE64": generate_kek_base64(), "KEK_VERSION": "1"},
        )
        self.env_patcher.start()

        self.app = create_app("testing")
        self.app.config["PRIVATE_STORAGE_PATH"] = self.temp_storage
        self.app.config["STORAGE_DIR"] = self.temp_storage
        self.app.config["LOGIN_RATE_LIMIT"] = "50 per minute"
        self.app.config["REGISTER_RATE_LIMIT"] = "50 per minute"
        self.app.config["UPLOAD_RATE_LIMIT"] = "50 per minute"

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
        self.assertEqual(resp.status_code, 200)
        m = re.search(rb'name="csrf_token"[^>]*value="([^"]+)"', resp.data)
        self.assertIsNotNone(m)
        return m.group(1).decode("utf-8")

    def _register_and_login(self, username: str, email: str, make_admin: bool = False):
        tok = self._get_csrf("/register")
        self.client.post(
            "/register",
            data={
                "csrf_token": tok,
                "username": username,
                "email": email,
                "full_name": username.title(),
                "password": "StrongPass!123",
                "confirm_password": "StrongPass!123",
            },
        )
        if make_admin:
            with self.app.app_context():
                u = User.query.filter_by(username=username).first()
                u.role = "ADMIN"
                db.session.commit()

        tok = self._get_csrf("/login")
        self.client.post(
            "/login",
            data={
                "csrf_token": tok,
                "identifier": username,
                "password": "StrongPass!123",
            },
        )

    def test_public_and_user_pages_render_and_hide_admin_ui(self):
        # Public pages
        r_home = self.client.get("/")
        self.assertEqual(r_home.status_code, 200)
        self.assertIn(b"Your Files. Your Control.", r_home.data)
        self.assertEqual(self.client.get("/login").status_code, 200)
        self.assertEqual(self.client.get("/register").status_code, 200)
        self.assertEqual(self.client.get("/profile").status_code, 302)

        # Register & login standard USER
        self._register_and_login("alice", "alice@example.com")

        # Upload a file
        tok = self._get_csrf("/files/upload")
        self.client.post(
            "/files/upload",
            data={
                "csrf_token": tok,
                "file": (io.BytesIO(VALID_PDF), "phase10_test.pdf", "application/pdf"),
            },
            content_type="multipart/form-data",
        )

        # User dashboard & profile show real DB data and hide admin navigation
        r_dash = self.client.get("/dashboard")
        self.assertEqual(r_dash.status_code, 200)
        self.assertIn(b"Total Encrypted Files", r_dash.data)
        self.assertNotIn(b"Admin Overview", r_dash.data)

        r_prof = self.client.get("/profile")
        self.assertEqual(r_prof.status_code, 200)
        self.assertIn(b"alice@example.com", r_prof.data)
        self.assertNotIn(b"$argon2id$", r_prof.data)

        # My Files search & filter
        r_files = self.client.get("/files?q=phase10&ext=pdf&sort=name")
        self.assertEqual(r_files.status_code, 200)
        self.assertIn(b"phase10_test.pdf", r_files.data)
        self.assertNotIn(b".enc", r_files.data)

        # Ordinary USER denied all admin pages
        for path in ("/admin/dashboard", "/admin/users", "/admin/files", "/admin/security"):
            self.assertEqual(self.client.get(path).status_code, 403)

    def test_admin_pages_user_status_control_and_files_overview(self):
        self._register_and_login("bob", "bob@example.com", make_admin=False)
        tok = self._get_csrf("/files")
        self.client.post("/logout", data={"csrf_token": tok})

        self._register_and_login("adminuser", "admin@example.com", make_admin=True)

        for path in (
            "/admin/dashboard",
            "/admin/users",
            "/admin/files",
            "/admin/security",
            "/admin/security/audit-logs",
            "/admin/security/events",
            "/admin/security/audit-integrity",
            "/admin/security/checkpoints",
        ):
            self.assertEqual(self.client.get(path).status_code, 200)

        # Admin suspends Bob via /admin/users/<id>/status
        with self.app.app_context():
            bob_id = User.query.filter_by(username="bob").first().id

        tok = self._get_csrf("/admin/users")
        r_status = self.client.post(
            f"/admin/users/{bob_id}/status",
            data={"csrf_token": tok, "account_status": "SUSPENDED"},
            follow_redirects=False,
        )
        self.assertEqual(r_status.status_code, 302)
        with self.app.app_context():
            self.assertEqual(db.session.get(User, bob_id).account_status, "SUSPENDED")


if __name__ == "__main__":
    unittest.main()

"""Phase 11 end-to-end integration test across Phases 1-10."""

import base64
import io
import os
from pathlib import Path
import re
import shutil
import tempfile
import unittest
from unittest.mock import patch

from app import create_app
from app.extensions import db, limiter
from app.models import AuditLog, ExternalShareLink, File, FileKey, User
from app.security.audit import verify_audit_chain
from app.security.crypto import calculate_sha256, generate_kek_base64

VALID_PDF = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n%%EOF\n"
VALID_PNG = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"


class Phase11IntegrationTests(unittest.TestCase):
    """End-to-end system validation across auth, upload, sharing, download, and audit."""

    def setUp(self):
        self.temp_storage = tempfile.mkdtemp(prefix="sfs_p11_int_")
        self.kek_b64 = generate_kek_base64()
        self.cp_key_b64 = base64.b64encode(os.urandom(32)).decode("ascii")
        self.env_patcher = patch.dict(
            os.environ,
            {
                "KEK_BASE64": self.kek_b64,
                "KEK_VERSION": "1",
                "AUDIT_CHECKPOINT_KEY_BASE64": self.cp_key_b64,
            },
        )
        self.env_patcher.start()

        self.app = create_app("testing")
        self.app.config["PRIVATE_STORAGE_PATH"] = self.temp_storage
        self.app.config["STORAGE_DIR"] = self.temp_storage
        self.app.config["AUDIT_CHECKPOINT_ENABLED"] = True
        self.app.config["AUDIT_CHECKPOINT_INTERVAL"] = 5
        self.app.config["LOGIN_RATE_LIMIT"] = "100 per minute"
        self.app.config["REGISTER_RATE_LIMIT"] = "100 per minute"
        self.app.config["UPLOAD_RATE_LIMIT"] = "100 per minute"
        self.app.config["EXTERNAL_SHARE_RATE_LIMIT"] = "100 per minute"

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

    def _register_and_login(self, username: str, email: str, admin: bool = False):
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
        if admin:
            with self.app.app_context():
                u = User.query.filter_by(username=username).first()
                u.role = "ADMIN"
                db.session.commit()
        self._login(username)

    def _login(self, username: str):
        tok = self._get_csrf("/login")
        self.client.post(
            "/login",
            data={
                "csrf_token": tok,
                "identifier": username,
                "password": "StrongPass!123",
            },
        )

    def _logout(self):
        tok = self._get_csrf("/files")
        self.client.post("/logout", data={"csrf_token": tok})

    def test_full_end_to_end_lifecycle(self):
        # 1. Register Alice, Bob, and Admin
        self._register_and_login("alice", "alice@example.com")
        # 2. Alice uploads PDF and PNG -> unique DEKs & private storage
        for fname, content, mime in (
            ("contract.pdf", VALID_PDF, "application/pdf"),
            ("diagram.png", VALID_PNG, "image/png"),
        ):
            tok = self._get_csrf("/files/upload")
            r_up = self.client.post(
                "/files/upload",
                data={"csrf_token": tok, "file": (io.BytesIO(content), fname, mime)},
                content_type="multipart/form-data",
            )
            self.assertEqual(r_up.status_code, 302)

        with self.app.app_context():
            files = File.query.order_by(File.id.asc()).all()
            self.assertEqual(len(files), 2)
            pdf_uuid = files[0].file_uuid
            keys = FileKey.query.all()
            self.assertNotEqual(keys[0].wrapped_dek, keys[1].wrapped_dek)
            # Encrypted files stored outside static
            self.assertTrue((Path(self.temp_storage) / files[0].stored_filename).exists())

        # 3. Alice downloads her PDF byte-for-byte
        r_dl = self.client.get(f"/files/{pdf_uuid}/download")
        self.assertEqual(r_dl.status_code, 200)
        self.assertEqual(r_dl.data, VALID_PDF)
        self.assertEqual(calculate_sha256(r_dl.data), calculate_sha256(VALID_PDF))
        self._logout()

        # 4. Bob registers, Alice shares VIEW_DOWNLOAD with Bob
        self._register_and_login("bob", "bob@example.com")
        with self.app.app_context():
            bob_id = User.query.filter_by(username="bob").first().id
        self._logout()

        self._login("alice")
        tok = self._get_csrf(f"/sharing/files/{pdf_uuid}/permissions")
        self.client.post(
            f"/sharing/files/{pdf_uuid}/share",
            data={
                "csrf_token": tok,
                "recipient_id": str(bob_id),
                "permission_type": "VIEW_DOWNLOAD",
            },
        )
        self._logout()

        # 5. Bob views metadata and downloads PDF
        self._login("bob")
        self.assertEqual(self.client.get(f"/files/{pdf_uuid}/details").status_code, 200)
        r_bob_dl = self.client.get(f"/files/{pdf_uuid}/download")
        self.assertEqual(r_bob_dl.status_code, 200)
        self.assertEqual(r_bob_dl.data, VALID_PDF)
        self._logout()

        # 6. Alice creates password-protected external link
        self._login("alice")
        tok = self._get_csrf(f"/external-sharing/files/{pdf_uuid}/links")
        r_ext = self.client.post(
            f"/external-sharing/files/{pdf_uuid}/create",
            data={
                "csrf_token": tok,
                "permission_type": "DOWNLOAD",
                "password": "ExternalPass!9",
                "max_access_count": "2",
            },
            follow_redirects=True,
        )
        m_link = re.search(rb"/external-share/([A-Za-z0-9_-]+)", r_ext.data)
        self.assertIsNotNone(m_link)
        raw_token = m_link.group(1).decode("utf-8")
        self._logout()

        # 7. Anonymous recipient verifies password and downloads PDF
        csrf = self._get_csrf(f"/external-share/{raw_token}")
        r_pw = self.client.post(
            f"/external-share/{raw_token}/verify-password",
            data={"csrf_token": csrf, "password": "ExternalPass!9"},
        )
        self.assertEqual(r_pw.status_code, 200)
        r_ext_dl = self.client.get(f"/external-share/{raw_token}/download")
        self.assertEqual(r_ext_dl.status_code, 200)
        self.assertEqual(r_ext_dl.data, VALID_PDF)

        # 8. Admin verifies complete hash chain and HMAC checkpoint
        self._register_and_login("secadmin", "secadmin@example.com", admin=True)
        tok = self._get_csrf("/admin/security/audit-integrity")
        r_ver = self.client.post(
            "/admin/security/audit-integrity/verify",
            data={"csrf_token": tok},
        )
        self.assertEqual(r_ver.status_code, 200)
        self.assertIn(b"ANCHORED_VALID", r_ver.data)

        with self.app.app_context():
            res = verify_audit_chain()
            self.assertTrue(res["valid"])
            self.assertEqual(res["checkpoint_status"], "ANCHORED_VALID")
            self.assertGreaterEqual(AuditLog.query.count(), 10)


if __name__ == "__main__":
    unittest.main()

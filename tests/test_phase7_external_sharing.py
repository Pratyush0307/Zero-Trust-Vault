"""Phase 7 tests for external secure sharing links, hashing, passwords, limits, and audit."""

from datetime import datetime, timedelta, timezone
import io
import os
import re
import shutil
import tempfile
import unittest
from unittest.mock import patch

from app import create_app
from app.extensions import db, limiter
from app.models import AuditLog, ExternalShareLink, File, User
from app.security.crypto import generate_kek_base64
from app.services.external_sharing import (
    ExternalShareError,
    authorize_external_access,
    create_external_share_link,
    hash_share_token,
    is_otp_configured,
)

VALID_PDF = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n%%EOF\n"


class Phase7ExternalSharingTests(unittest.TestCase):
    """Verify external share link creation, validation, passwords, limits, and revocation."""

    def setUp(self):
        self.temp_storage = tempfile.mkdtemp(prefix="sfs_p7_")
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
        self.app.config["EXTERNAL_SHARE_RATE_LIMIT"] = "50 per minute"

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

    def _register_and_login(self, username: str, email: str):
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

    def _upload_pdf(self) -> str:
        tok = self._get_csrf("/files/upload")
        self.client.post(
            "/files/upload",
            data={
                "csrf_token": tok,
                "file": (io.BytesIO(VALID_PDF), "ext_doc.pdf", "application/pdf"),
            },
            content_type="multipart/form-data",
        )
        with self.app.app_context():
            return File.query.order_by(File.id.desc()).first().file_uuid

    # ------------------------------------------------------------------
    # Link Creation, Token Hashing & OTP Availability
    # ------------------------------------------------------------------
    def test_link_creation_token_hashing_validation_and_otp_guard(self):
        # Anonymous cannot access owner routes
        self.assertEqual(self.client.get("/external-sharing").status_code, 302)

        self._register_and_login("alice", "alice@example.com")
        file_uuid = self._upload_pdf()
        self._logout()
        self._register_and_login("bob", "bob@example.com")
        self._logout()

        with self.app.app_context():
            alice = User.query.filter_by(username="alice").first()
            bob = User.query.filter_by(username="bob").first()

            # OTP cannot be falsely enabled without email delivery
            self.assertFalse(is_otp_configured())
            with self.assertRaises(ExternalShareError):
                create_external_share_link(
                    owner_id=alice.id,
                    file_id=file_uuid,
                    otp_required=True,
                )

            # Non-owner cannot create link
            with self.assertRaises(ExternalShareError) as ctx:
                create_external_share_link(owner_id=bob.id, file_id=file_uuid)
            self.assertEqual(ctx.exception.status_code, 403)

            # Past expiration & invalid access limit rejected
            with self.assertRaises(ExternalShareError):
                create_external_share_link(
                    owner_id=alice.id,
                    file_id=file_uuid,
                    expires_at=datetime.now(timezone.utc) - timedelta(minutes=1),
                )
            with self.assertRaises(ExternalShareError):
                create_external_share_link(
                    owner_id=alice.id,
                    file_id=file_uuid,
                    max_access_count=0,
                )

            # Valid link creation stores only SHA-256 token_hash
            link, raw_token = create_external_share_link(
                owner_id=alice.id,
                file_id=file_uuid,
                max_access_count=2,
            )
            self.assertGreaterEqual(len(raw_token), 32)
            self.assertNotEqual(link.token_hash, raw_token)
            self.assertEqual(link.token_hash, hash_share_token(raw_token))
            self.assertIsNone(link.password_hash)

            # Audit log never contains raw token or token hash
            audit = AuditLog.query.filter_by(action="EXTERNAL_SHARE_CREATED").first()
            self.assertIsNotNone(audit)
            self.assertNotIn(raw_token, audit.event_details)
            self.assertNotIn(link.token_hash, audit.event_details)

        # Public access succeeds twice, then EXHAUSTED on 3rd attempt
        r1 = self.client.get(f"/external-share/{raw_token}")
        self.assertEqual(r1.status_code, 200)
        self.assertIn(b"External Access Granted", r1.data)

        r2 = self.client.get(f"/external-share/{raw_token}")
        self.assertEqual(r2.status_code, 200)

        r3 = self.client.get(f"/external-share/{raw_token}")
        self.assertEqual(r3.status_code, 404)
        self.assertIn(b"Share Link Unavailable", r3.data)

        # Modified/invalid tokens rejected
        self.assertEqual(self.client.get(f"/external-share/{raw_token}x").status_code, 404)
        self.assertEqual(self.client.get("/external-share/short").status_code, 404)

    # ------------------------------------------------------------------
    # Password Protection, Rate Limiting & Failed Access Count
    # ------------------------------------------------------------------
    def test_password_protected_link_and_rate_limiting(self):
        self._register_and_login("alice", "alice@example.com")
        file_uuid = self._upload_pdf()

        with self.app.app_context():
            alice = User.query.filter_by(username="alice").first()
            link, raw_token = create_external_share_link(
                owner_id=alice.id,
                file_id=file_uuid,
                password="LinkSecret!99",
                max_access_count=5,
            )
            self.assertTrue(link.password_hash.startswith("$argon2id$"))
            self.assertNotEqual(link.password_hash, "LinkSecret!99")
            link_id = link.id
        self._logout()

        # GET prompts for password and does NOT increment access_count
        r_get = self.client.get(f"/external-share/{raw_token}")
        self.assertEqual(r_get.status_code, 200)
        self.assertIn(b"Password Required", r_get.data)

        tok = self._get_csrf(f"/external-share/{raw_token}")
        r_wrong = self.client.post(
            f"/external-share/{raw_token}/verify-password",
            data={"csrf_token": tok, "password": "WrongPassword"},
        )
        self.assertEqual(r_wrong.status_code, 403)

        with self.app.app_context():
            self.assertEqual(db.session.get(ExternalShareLink, link_id).access_count, 0)
            self.assertIsNotNone(
                AuditLog.query.filter_by(action="EXTERNAL_SHARE_PASSWORD_FAILED").first()
            )

        # Correct password succeeds and increments access_count to 1
        tok = self._get_csrf(f"/external-share/{raw_token}")
        r_ok = self.client.post(
            f"/external-share/{raw_token}/verify-password",
            data={"csrf_token": tok, "password": "LinkSecret!99"},
        )
        self.assertEqual(r_ok.status_code, 200)
        self.assertIn(b"External Access Granted", r_ok.data)
        with self.app.app_context():
            self.assertEqual(db.session.get(ExternalShareLink, link_id).access_count, 1)

        # Rate limit activates on public verify-password
        self.app.config["EXTERNAL_SHARE_RATE_LIMIT"] = "2 per minute"
        limiter.reset()
        for _ in range(2):
            self.client.post(
                f"/external-share/{raw_token}/verify-password",
                data={"csrf_token": tok, "password": "Wrong"},
            )
        r_429 = self.client.post(
            f"/external-share/{raw_token}/verify-password",
            data={"csrf_token": tok, "password": "Wrong"},
        )
        self.assertEqual(r_429.status_code, 429)

    # ------------------------------------------------------------------
    # Revocation, Expiration, Deleted File & Owner-Only Management
    # ------------------------------------------------------------------
    def test_revocation_expiration_deleted_file_and_idor(self):
        self._register_and_login("alice", "alice@example.com")
        file_uuid = self._upload_pdf()

        # Alice creates link via HTTP route (one-time URL shown once)
        tok = self._get_csrf(f"/external-sharing/files/{file_uuid}/links")
        r_create = self.client.post(
            f"/external-sharing/files/{file_uuid}/create",
            data={"csrf_token": tok, "permission_type": "DOWNLOAD"},
            follow_redirects=True,
        )
        self.assertEqual(r_create.status_code, 200)
        self.assertIn(b"/external-share/", r_create.data)

        # Refresh page: raw URL must NOT be shown again
        r_refresh = self.client.get(f"/external-sharing/files/{file_uuid}/links")
        self.assertNotIn(b"generatedLinkInput", r_refresh.data)

        with self.app.app_context():
            link = ExternalShareLink.query.first()
            link_id = link.id
            alice = User.query.filter_by(username="alice").first()
            _, raw_token_2 = create_external_share_link(
                owner_id=alice.id, file_id=file_uuid
            )
        self._logout()

        # Bob cannot view or revoke Alice's external links
        self._register_and_login("bob", "bob@example.com")
        self.assertEqual(
            self.client.get(f"/external-sharing/files/{file_uuid}/links").status_code,
            403,
        )
        tok = self._get_csrf("/files")
        self.assertEqual(
            self.client.post(
                f"/external-sharing/links/{link_id}/revoke",
                data={"csrf_token": tok},
            ).status_code,
            403,
        )
        self._logout()

        # Alice revokes link_id -> remains in DB and blocks access
        self._login("alice")
        tok = self._get_csrf(f"/external-sharing/files/{file_uuid}/links")
        r_rev = self.client.post(
            f"/external-sharing/links/{link_id}/revoke",
            data={"csrf_token": tok},
        )
        self.assertEqual(r_rev.status_code, 302)
        with self.app.app_context():
            revoked_link = db.session.get(ExternalShareLink, link_id)
            self.assertTrue(revoked_link.is_revoked)
            self.assertEqual(revoked_link.computed_status, "REVOKED")
            self.assertIsNotNone(AuditLog.query.filter_by(action="EXTERNAL_SHARE_REVOKED").first())

        # Expired link rejected
        with self.app.app_context():
            link2 = ExternalShareLink.query.filter_by(
                token_hash=hash_share_token(raw_token_2)
            ).first()
            link2.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
            db.session.commit()
            res_exp = authorize_external_access(token=raw_token_2)
            self.assertFalse(res_exp["authorized"])
            self.assertIsNotNone(AuditLog.query.filter_by(action="EXTERNAL_SHARE_EXPIRED").first())

            # Deleted file rejected even for active link
            link2.expires_at = datetime.now(timezone.utc) + timedelta(hours=1)
            link2.file.file_status = "DELETED"
            db.session.commit()
            res_del = authorize_external_access(token=raw_token_2)
            self.assertFalse(res_del["authorized"])


if __name__ == "__main__":
    unittest.main()

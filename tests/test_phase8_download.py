"""Phase 8 tests for secure file download, decryption, and integrity verification."""

from datetime import datetime, timedelta, timezone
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
from app.models import AuditLog, ExternalShareLink, File, FileKey, SecurityEvent, User
from app.security.crypto import calculate_sha256, generate_kek_base64
from app.services.external_sharing import create_external_share_link
from app.sharing.services import revoke_permission, share_file, update_permission

VALID_PDF = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n%%EOF\n"


class Phase8DownloadTests(unittest.TestCase):
    """Verify internal/external download authorization, AES-GCM decrypt, and SHA-256."""

    def setUp(self):
        self.temp_storage = tempfile.mkdtemp(prefix="sfs_p8_")
        self.kek_b64 = generate_kek_base64()
        self.env_patcher = patch.dict(
            os.environ,
            {"KEK_BASE64": self.kek_b64, "KEK_VERSION": "1"},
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

    def _upload_pdf(self, filename="blueprint.pdf") -> str:
        tok = self._get_csrf("/files/upload")
        self.client.post(
            "/files/upload",
            data={
                "csrf_token": tok,
                "file": (io.BytesIO(VALID_PDF), filename, "application/pdf"),
            },
            content_type="multipart/form-data",
        )
        with self.app.app_context():
            return File.query.order_by(File.id.desc()).first().file_uuid

    # ------------------------------------------------------------------
    # A. Internal Authorization & Secure Headers
    # ------------------------------------------------------------------
    def test_internal_download_authorization_matrix_and_headers(self):
        self._register_and_login("alice", "alice@example.com")
        file_uuid = self._upload_pdf()

        # Owner download succeeds with security headers and exact SHA-256
        r_owner = self.client.get(f"/files/{file_uuid}/download")
        self.assertEqual(r_owner.status_code, 200)
        self.assertEqual(r_owner.data, VALID_PDF)
        self.assertEqual(calculate_sha256(r_owner.data), calculate_sha256(VALID_PDF))
        self.assertIn("attachment", r_owner.headers.get("Content-Disposition", ""))
        self.assertEqual(r_owner.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(r_owner.headers.get("Cache-Control"), "no-store")
        self.assertEqual(r_owner.headers.get("Pragma"), "no-cache")
        self._logout()

        # Unauthenticated redirected
        self.assertEqual(self.client.get(f"/files/{file_uuid}/download").status_code, 302)

        # Register Bob & Charlie
        self._register_and_login("bob", "bob@example.com")
        # Unshared Bob denied & decryption never called
        with patch("app.uploads.routes.retrieve_and_decrypt_file") as mock_dec:
            self.assertEqual(self.client.get(f"/files/{file_uuid}/download").status_code, 403)
            mock_dec.assert_not_called()
        self._logout()

        # Alice shares VIEW -> Bob cannot download
        with self.app.app_context():
            alice = User.query.filter_by(username="alice").first()
            bob = User.query.filter_by(username="bob").first()
            p1 = share_file(
                owner_id=alice.id,
                file_id=file_uuid,
                recipient_id=bob.id,
                permission_type="VIEW",
            )
            p1_id = p1.id

        self._login("bob")
        self.assertEqual(self.client.get(f"/files/{file_uuid}/download").status_code, 403)
        self._logout()

        # Update to DOWNLOAD -> Bob can download
        with self.app.app_context():
            alice = User.query.filter_by(username="alice").first()
            p2 = update_permission(
                owner_id=alice.id, permission_id=p1_id, new_permission_type="DOWNLOAD"
            )
            p2_id = p2.id

        self._login("bob")
        r_bob = self.client.get(f"/files/{file_uuid}/download")
        self.assertEqual(r_bob.status_code, 200)
        self.assertEqual(r_bob.data, VALID_PDF)
        self._logout()

        # Revoke -> Bob immediately denied
        with self.app.app_context():
            alice = User.query.filter_by(username="alice").first()
            revoke_permission(owner_id=alice.id, permission_id=p2_id)

        self._login("bob")
        self.assertEqual(self.client.get(f"/files/{file_uuid}/download").status_code, 403)
        self._logout()

        # Expired permission denied
        with self.app.app_context():
            alice = User.query.filter_by(username="alice").first()
            bob = User.query.filter_by(username="bob").first()
            p3 = share_file(
                owner_id=alice.id,
                file_id=file_uuid,
                recipient_id=bob.id,
                permission_type="VIEW_DOWNLOAD",
                expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
            )
            p3.expires_at = datetime.now(timezone.utc) - timedelta(seconds=5)
            db.session.commit()

        self._login("bob")
        self.assertEqual(self.client.get(f"/files/{file_uuid}/download").status_code, 403)

    # ------------------------------------------------------------------
    # B. External Sharing Downloads & Access Counting
    # ------------------------------------------------------------------
    def test_external_download_flow_password_and_limits(self):
        self._register_and_login("alice", "alice@example.com")
        file_uuid = self._upload_pdf()
        with self.app.app_context():
            alice = User.query.filter_by(username="alice").first()
            link1, tok1 = create_external_share_link(
                owner_id=alice.id,
                file_id=file_uuid,
                permission_type="DOWNLOAD",
                max_access_count=1,
            )
            link2, tok2 = create_external_share_link(
                owner_id=alice.id,
                file_id=file_uuid,
                permission_type="VIEW_DOWNLOAD",
                password="ExtPass!99",
                max_access_count=2,
            )
            link3, tok3 = create_external_share_link(
                owner_id=alice.id,
                file_id=file_uuid,
                permission_type="VIEW",
            )
            link1_id = link1.id
            link2_id = link2.id
        self._logout()

        # Visit landing page then download (no double-counting; max_access_count=1 succeeds once)
        r_land = self.client.get(f"/external-share/{tok1}")
        self.assertEqual(r_land.status_code, 200)
        self.assertIn(b"Download Decrypted File", r_land.data)

        r_dl1 = self.client.get(f"/external-share/{tok1}/download")
        self.assertEqual(r_dl1.status_code, 200)
        self.assertEqual(r_dl1.data, VALID_PDF)
        with self.app.app_context():
            self.assertEqual(db.session.get(ExternalShareLink, link1_id).access_count, 1)

        # Exhausted on second attempt
        self.assertEqual(self.client.get(f"/external-share/{tok1}/download").status_code, 404)

        # Password-protected link denies direct download without verification
        self.assertEqual(self.client.get(f"/external-share/{tok2}/download").status_code, 403)
        csrf = self._get_csrf(f"/external-share/{tok2}")
        self.assertEqual(
            self.client.post(
                f"/external-share/{tok2}/verify-password",
                data={"csrf_token": csrf, "password": "ExtPass!99"},
            ).status_code,
            200,
        )
        r_dl2 = self.client.get(f"/external-share/{tok2}/download")
        self.assertEqual(r_dl2.status_code, 200)
        self.assertEqual(r_dl2.data, VALID_PDF)
        with self.app.app_context():
            self.assertEqual(db.session.get(ExternalShareLink, link2_id).access_count, 1)

        # VIEW-only external link cannot download
        self.assertEqual(self.client.get(f"/external-share/{tok3}/download").status_code, 403)

    # ------------------------------------------------------------------
    # C, D, E, F. Cryptographic Tampering, Missing Key/File & Audit Logs
    # ------------------------------------------------------------------
    def test_tampering_kek_errors_and_missing_storage_fail_closed(self):
        self._register_and_login("alice", "alice@example.com")
        file_uuid = self._upload_pdf()

        with self.app.app_context():
            f = File.query.filter_by(file_uuid=file_uuid).first()
            enc_file = Path(self.temp_storage) / f.stored_filename
            original_ct = enc_file.read_bytes()
            orig_sha = f.original_sha256

        # 1. Tamper ciphertext -> fails authentication tag, no plaintext returned
        tampered = bytearray(original_ct)
        tampered[0] ^= 0xFF
        enc_file.write_bytes(bytes(tampered))
        r_ct = self.client.get(f"/files/{file_uuid}/download")
        self.assertEqual(r_ct.status_code, 302)
        self.assertNotIn(b"%PDF-", r_ct.data)
        with self.app.app_context():
            self.assertIsNotNone(
                SecurityEvent.query.filter_by(
                    event_type="FILE_AUTHENTICATION_TAG_FAILED"
                ).first()
            )
        enc_file.write_bytes(original_ct)

        # 2. Tamper stored SHA-256 -> fails integrity check, no plaintext returned
        with self.app.app_context():
            f = File.query.filter_by(file_uuid=file_uuid).first()
            f.original_sha256 = "0" * 64
            db.session.commit()
        r_sha = self.client.get(f"/files/{file_uuid}/download")
        self.assertEqual(r_sha.status_code, 302)
        self.assertNotIn(b"%PDF-", r_sha.data)
        with self.app.app_context():
            self.assertIsNotNone(
                SecurityEvent.query.filter_by(
                    event_type="FILE_INTEGRITY_VERIFICATION_FAILED"
                ).first()
            )
            f = File.query.filter_by(file_uuid=file_uuid).first()
            f.original_sha256 = orig_sha
            db.session.commit()

        # 3. Wrong KEK -> fails unwrapping/key lookup
        with patch.dict(os.environ, {"KEK_BASE64": generate_kek_base64()}):
            r_kek = self.client.get(f"/files/{file_uuid}/download")
            self.assertEqual(r_kek.status_code, 302)

        # 4. Missing ciphertext on disk -> FILE_STORAGE_MISSING (404)
        enc_file.unlink()
        r_miss = self.client.get(f"/files/{file_uuid}/download")
        self.assertEqual(r_miss.status_code, 404)
        with self.app.app_context():
            self.assertIsNotNone(
                SecurityEvent.query.filter_by(event_type="FILE_STORAGE_MISSING").first()
            )
            # Confirm no plaintext PDF bytes in any audit log
            for log in AuditLog.query.all():
                self.assertNotIn("%PDF-1.4", log.event_details)


if __name__ == "__main__":
    unittest.main()

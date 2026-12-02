"""Phase 5 tests for secure file upload, validation, encryption, storage, and ownership."""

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
from app.models import AuditLog, File, FileKey, SecurityEvent, User
from app.security.crypto import (
    EnvKEKProvider,
    build_file_aad,
    build_wrapping_aad,
    calculate_sha256,
    combine_ciphertext_and_tag,
    decrypt_and_verify,
    generate_kek_base64,
)


VALID_PDF_BYTES = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n%%EOF\n"
VALID_PNG_BYTES = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"


class Phase5UploadTests(unittest.TestCase):
    """Verify secure file upload, validation, AES-256-GCM storage, and IDOR protection."""

    def setUp(self):
        self.temp_storage = tempfile.mkdtemp(prefix="sfs_test_storage_")
        self.kek_b64 = generate_kek_base64()
        self.env_patcher = patch.dict(
            os.environ,
            {
                "KEK_BASE64": self.kek_b64,
                "KEK_VERSION": "1",
            },
        )
        self.env_patcher.start()

        self.app = create_app("testing")
        self.app.config["PRIVATE_STORAGE_PATH"] = self.temp_storage
        self.app.config["STORAGE_DIR"] = self.temp_storage
        self.app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024  # 1 MB for tests
        self.app.config["UPLOAD_RATE_LIMIT"] = "20 per minute"
        self.app.config["LOGIN_RATE_LIMIT"] = "20 per minute"
        self.app.config["REGISTER_RATE_LIMIT"] = "20 per minute"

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

    def _create_and_login(self, username="alice", email="alice@example.com"):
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
        tok = self._get_csrf("/login")
        self.client.post(
            "/login",
            data={
                "csrf_token": tok,
                "identifier": username,
                "password": "StrongPass!123",
            },
        )

    def _upload(self, file_tuple, extra_data=None):
        tok = self._get_csrf("/files/upload")
        data = {"csrf_token": tok}
        if file_tuple is not None:
            data["file"] = file_tuple
        if extra_data:
            data.update(extra_data)
        return self.client.post(
            "/files/upload",
            data=data,
            content_type="multipart/form-data",
            follow_redirects=False,
        )

    # ------------------------------------------------------------------
    # Validation Tests
    # ------------------------------------------------------------------
    def test_validation_rejects_invalid_uploads(self):
        self._create_and_login()

        # Missing file
        r_missing = self._upload(None)
        self.assertEqual(r_missing.status_code, 200)
        self.assertIn(b"No file part", r_missing.data)

        # Empty filename
        r_empty_name = self._upload((io.BytesIO(VALID_PDF_BYTES), "", "application/pdf"))
        self.assertEqual(r_empty_name.status_code, 200)
        self.assertIn(b"Please select a file", r_empty_name.data)

        # Disallowed extension
        r_exe = self._upload((io.BytesIO(b"MZ1234"), "malware.exe", "application/octet-stream"))
        self.assertEqual(r_exe.status_code, 200)
        self.assertIn(b"not permitted", r_exe.data)

        # Spoofed PDF magic bytes
        r_spoof = self._upload((io.BytesIO(b"Not a real PDF"), "fake.pdf", "application/pdf"))
        self.assertEqual(r_spoof.status_code, 200)
        self.assertIn(b"does not match", r_spoof.data)

        # Blocked MIME type
        r_mime = self._upload((io.BytesIO(VALID_PDF_BYTES), "doc.pdf", "text/html"))
        self.assertEqual(r_mime.status_code, 200)
        self.assertIn(b"MIME type is not permitted", r_mime.data)

        # Path traversal filename
        r_trav = self._upload((io.BytesIO(VALID_PDF_BYTES), "../../evil.pdf", "application/pdf"))
        self.assertEqual(r_trav.status_code, 200)
        self.assertIn(b"Invalid filename", r_trav.data)

        # Oversized file (> 1 MB)
        oversized = b"%PDF-1.4\n" + (b"A" * (1024 * 1024 + 100))
        r_big = self._upload((io.BytesIO(oversized), "big.pdf", "application/pdf"))
        self.assertEqual(r_big.status_code, 413)

    # ------------------------------------------------------------------
    # Encryption & Storage Tests
    # ------------------------------------------------------------------
    def test_valid_pdf_and_png_upload_encrypts_and_stores_safely(self):
        self._create_and_login()

        # Upload PDF + spoofed owner_id in form (must be ignored)
        r_pdf = self._upload(
            (io.BytesIO(VALID_PDF_BYTES), "confidential_report.pdf", "application/pdf"),
            extra_data={"owner_id": "9999"},
        )
        self.assertEqual(r_pdf.status_code, 302)

        r_png = self._upload((io.BytesIO(VALID_PNG_BYTES), "diagram.png", "image/png"))
        self.assertEqual(r_png.status_code, 302)

        with self.app.app_context():
            user = User.query.filter_by(username="alice").first()
            files = File.query.order_by(File.id.asc()).all()
            self.assertEqual(len(files), 2)

            pdf_rec, png_rec = files[0], files[1]
            self.assertEqual(pdf_rec.owner_id, user.id)
            self.assertEqual(pdf_rec.original_filename, "confidential_report.pdf")
            self.assertEqual(pdf_rec.original_sha256, calculate_sha256(VALID_PDF_BYTES))
            self.assertNotEqual(pdf_rec.stored_filename, "confidential_report.pdf")
            self.assertTrue(pdf_rec.stored_filename.endswith(".enc"))

            # Verify ciphertext on disk differs from plaintext & no temp files remain
            stored_files = list(Path(self.temp_storage).iterdir())
            self.assertEqual(len(stored_files), 2)
            self.assertFalse(any(p.name.startswith(".tmp_") for p in stored_files))

            disk_bytes = (Path(self.temp_storage) / pdf_rec.stored_filename).read_bytes()
            self.assertNotEqual(disk_bytes, VALID_PDF_BYTES)
            self.assertNotIn(b"%PDF-1.4", disk_bytes)

            # Verify FileKey exists, nonces differ, and decrypt_and_verify recovers plaintext
            k1 = pdf_rec.keys.first()
            k2 = png_rec.keys.first()
            self.assertIsNotNone(k1)
            self.assertNotEqual(k1.wrapped_dek, k2.wrapped_dek)
            self.assertNotEqual(k1.wrapping_nonce, pdf_rec.nonce)

            kek = EnvKEKProvider().get_kek(k1.kek_version)
            recovered = decrypt_and_verify(
                ciphertext=combine_ciphertext_and_tag(disk_bytes, pdf_rec.authentication_tag),
                wrapped_dek=k1.wrapped_dek,
                encryption_nonce=pdf_rec.nonce,
                wrapping_nonce=k1.wrapping_nonce,
                expected_sha256=pdf_rec.original_sha256,
                kek=kek,
                encryption_aad=build_file_aad(
                    file_id=pdf_rec.file_uuid,
                    owner_id=pdf_rec.owner_id,
                    encryption_version=pdf_rec.encryption_version,
                ),
                wrapping_aad=build_wrapping_aad(
                    file_id=pdf_rec.file_uuid,
                    kek_version=k1.kek_version,
                    key_version=k1.key_version,
                ),
            )
            self.assertEqual(recovered, VALID_PDF_BYTES)
            self.assertEqual(AuditLog.query.filter_by(action="FILE_UPLOAD_SUCCEEDED").count(), 2)

    def test_db_failure_cleans_up_encrypted_files(self):
        self._create_and_login()

        with patch("app.storage.file_service.db.session.flush", side_effect=RuntimeError("DB down")):
            resp = self._upload((io.BytesIO(VALID_PDF_BYTES), "fail.pdf", "application/pdf"))
            self.assertEqual(resp.status_code, 200)
            self.assertIn(b"could not be completed", resp.data)

        # No orphaned files on disk or DB rows
        self.assertEqual(list(Path(self.temp_storage).iterdir()), [])
        with self.app.app_context():
            self.assertEqual(File.query.count(), 0)
            self.assertEqual(FileKey.query.count(), 0)
            self.assertIsNotNone(
                SecurityEvent.query.filter_by(event_type="STORAGE_FAILURE").first()
            )

    # ------------------------------------------------------------------
    # Auth, IDOR, CSRF, and Rate Limit Tests
    # ------------------------------------------------------------------
    def test_anonymous_blocked_and_idor_prevented(self):
        self.assertEqual(self.client.get("/files").status_code, 302)
        self.assertEqual(self.client.get("/files/upload").status_code, 302)

        # Alice uploads a file
        self._create_and_login("alice", "alice@example.com")
        self._upload((io.BytesIO(VALID_PDF_BYTES), "secret.pdf", "application/pdf"))
        with self.app.app_context():
            file_uuid = File.query.first().file_uuid

        # Sign out and log in as Bob
        tok = self._get_csrf("/files")
        self.client.post("/logout", data={"csrf_token": tok})
        self._create_and_login("bob", "bob@example.com")

        # Bob cannot see Alice's file in /files or access /files/<uuid>/details
        bob_list = self.client.get("/files")
        self.assertEqual(bob_list.status_code, 200)
        self.assertNotIn(b"secret.pdf", bob_list.data)

        bob_details = self.client.get(f"/files/{file_uuid}/details")
        self.assertEqual(bob_details.status_code, 403)
        with self.app.app_context():
            self.assertIsNotNone(
                SecurityEvent.query.filter_by(event_type="IDOR_FILE_METADATA_ATTEMPT").first()
            )

    def test_csrf_and_upload_rate_limit(self):
        self._create_and_login()

        # Missing CSRF rejected
        r_nocsrf = self.client.post(
            "/files/upload",
            data={"file": (io.BytesIO(VALID_PDF_BYTES), "a.pdf", "application/pdf")},
            content_type="multipart/form-data",
        )
        self.assertEqual(r_nocsrf.status_code, 400)

        # Rate limiting
        self.app.config["UPLOAD_RATE_LIMIT"] = "2 per minute"
        limiter.reset()
        for idx in range(2):
            r = self._upload((io.BytesIO(VALID_PDF_BYTES), f"f{idx}.pdf", "application/pdf"))
            self.assertEqual(r.status_code, 302)

        r_limited = self._upload((io.BytesIO(VALID_PDF_BYTES), "f3.pdf", "application/pdf"))
        self.assertEqual(r_limited.status_code, 429)

    def test_ajax_upload_json_responses_and_txt_csv_support(self):
        self._create_and_login()

        # Valid TXT via AJAX JSON
        tok = self._get_csrf("/files/upload")
        r_txt = self.client.post(
            "/files/upload",
            data={"csrf_token": tok, "file": (io.BytesIO(b"hello zero trust\n"), "notes.txt", "text/plain")},
            headers={"X-Requested-With": "XMLHttpRequest", "Accept": "application/json"},
            content_type="multipart/form-data",
        )
        self.assertEqual(r_txt.status_code, 200)
        j_txt = r_txt.get_json()
        self.assertTrue(j_txt["success"])
        self.assertIn("/files/", j_txt["redirect_url"])

        # Valid CSV via AJAX JSON
        tok = self._get_csrf("/files/upload")
        r_csv = self.client.post(
            "/files/upload",
            data={"csrf_token": tok, "file": (io.BytesIO(b"col1,col2\n1,2\n"), "data.csv", "text/csv")},
            headers={"X-Requested-With": "XMLHttpRequest", "Accept": "application/json"},
            content_type="multipart/form-data",
        )
        self.assertEqual(r_csv.status_code, 200)
        self.assertTrue(r_csv.get_json()["success"])

        # Invalid extension via AJAX JSON -> 400
        tok = self._get_csrf("/files/upload")
        r_bad = self.client.post(
            "/files/upload",
            data={"csrf_token": tok, "file": (io.BytesIO(b"MZ"), "bad.exe", "application/octet-stream")},
            headers={"X-Requested-With": "XMLHttpRequest", "Accept": "application/json"},
            content_type="multipart/form-data",
        )
        self.assertEqual(r_bad.status_code, 400)
        self.assertFalse(r_bad.get_json()["success"])

        # Missing/invalid KEK via AJAX JSON -> 500
        with patch.dict(os.environ, {"KEK_BASE64": "invalid-base64"}):
            tok = self._get_csrf("/files/upload")
            r_kek = self.client.post(
                "/files/upload",
                data={"csrf_token": tok, "file": (io.BytesIO(VALID_PDF_BYTES), "doc.pdf", "application/pdf")},
                headers={"X-Requested-With": "XMLHttpRequest", "Accept": "application/json"},
                content_type="multipart/form-data",
            )
            self.assertEqual(r_kek.status_code, 500)
            j_kek = r_kek.get_json()
            self.assertFalse(j_kek["success"])
            self.assertIn("Encryption key configuration error", j_kek["message"])


if __name__ == "__main__":
    unittest.main()

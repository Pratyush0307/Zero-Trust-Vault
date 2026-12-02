"""Phase 6 tests for internal file sharing, permission lifecycle, expiration, and IDOR."""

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
from app.models import AuditLog, File, FilePermission, SecurityEvent, User
from app.security.crypto import generate_kek_base64
from app.sharing.permissions import (
    check_file_permission,
    expire_stale_permissions,
    is_file_owner,
)
from app.sharing.services import (
    SharingError,
    revoke_permission,
    share_file,
    update_permission,
)

VALID_PDF = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n%%EOF\n"


class Phase6SharingTests(unittest.TestCase):
    """Verify internal sharing, authorization matrix, expiration, revocation, and IDOR."""

    def setUp(self):
        self.temp_storage = tempfile.mkdtemp(prefix="sfs_p6_")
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

    def _upload_pdf(self, filename="shared_doc.pdf") -> str:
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
    # Permission Assignment, Update & Revocation Lifecycle
    # ------------------------------------------------------------------
    def test_sharing_lifecycle_assignment_update_revocation_and_history(self):
        self._register_and_login("alice", "alice@example.com")
        file_uuid = self._upload_pdf()
        self._logout()

        self._register_and_login("bob", "bob@example.com")
        self._logout()
        self._login("alice")

        with self.app.app_context():
            alice = User.query.filter_by(username="alice").first()
            bob = User.query.filter_by(username="bob").first()

            # Self-share rejected
            with self.assertRaises(SharingError):
                share_file(
                    owner_id=alice.id,
                    file_id=file_uuid,
                    recipient_id=alice.id,
                    permission_type="VIEW",
                )

            # Unknown recipient rejected
            with self.assertRaises(SharingError):
                share_file(
                    owner_id=alice.id,
                    file_id=file_uuid,
                    recipient_id=99999,
                    permission_type="VIEW",
                )

            # Invalid permission type rejected
            with self.assertRaises(SharingError):
                share_file(
                    owner_id=alice.id,
                    file_id=file_uuid,
                    recipient_id=bob.id,
                    permission_type="ADMIN",
                )

            # Past expiration rejected
            with self.assertRaises(SharingError):
                share_file(
                    owner_id=alice.id,
                    file_id=file_uuid,
                    recipient_id=bob.id,
                    permission_type="VIEW",
                    expires_at=datetime.now(timezone.utc) - timedelta(minutes=5),
                )

            # Grant VIEW
            p1 = share_file(
                owner_id=alice.id,
                file_id=file_uuid,
                recipient_id=bob.id,
                permission_type="VIEW",
            )
            self.assertEqual(p1.permission_status, "ACTIVE")
            self.assertTrue(check_file_permission(bob.id, file_uuid, "VIEW"))
            self.assertFalse(check_file_permission(bob.id, file_uuid, "DOWNLOAD"))
            self.assertFalse(check_file_permission(bob.id, file_uuid, "MANAGE"))

            # Duplicate active permission rejected
            with self.assertRaises(SharingError):
                share_file(
                    owner_id=alice.id,
                    file_id=file_uuid,
                    recipient_id=bob.id,
                    permission_type="DOWNLOAD",
                )

            # Update VIEW -> DOWNLOAD (preserves history)
            p2 = update_permission(
                owner_id=alice.id,
                permission_id=p1.id,
                new_permission_type="DOWNLOAD",
            )
            self.assertFalse(check_file_permission(bob.id, file_uuid, "VIEW"))
            self.assertTrue(check_file_permission(bob.id, file_uuid, "DOWNLOAD"))

            # Update DOWNLOAD -> VIEW_DOWNLOAD
            p3 = update_permission(
                owner_id=alice.id,
                permission_id=p2.id,
                new_permission_type="VIEW_DOWNLOAD",
            )
            self.assertTrue(check_file_permission(bob.id, file_uuid, "VIEW"))
            self.assertTrue(check_file_permission(bob.id, file_uuid, "DOWNLOAD"))
            self.assertTrue(check_file_permission(bob.id, file_uuid, "VIEW_DOWNLOAD"))

            # Revoke immediately
            revoke_permission(owner_id=alice.id, permission_id=p3.id)
            self.assertFalse(check_file_permission(bob.id, file_uuid, "VIEW"))
            self.assertFalse(check_file_permission(bob.id, file_uuid, "DOWNLOAD"))

            # All 3 historical records remain preserved in DB
            self.assertEqual(FilePermission.query.count(), 3)
            self.assertIsNotNone(AuditLog.query.filter_by(action="FILE_SHARED").first())
            self.assertIsNotNone(AuditLog.query.filter_by(action="PERMISSION_UPDATED").first())
            self.assertIsNotNone(AuditLog.query.filter_by(action="PERMISSION_REVOKED").first())

    # ------------------------------------------------------------------
    # Expiration Enforcement Tests
    # ------------------------------------------------------------------
    def test_expired_permission_denied_immediately_even_before_cleanup(self):
        self._register_and_login("alice", "alice@example.com")
        file_uuid = self._upload_pdf()
        self._logout()
        self._register_and_login("bob", "bob@example.com")
        self._logout()

        with self.app.app_context():
            alice = User.query.filter_by(username="alice").first()
            bob = User.query.filter_by(username="bob").first()
            future = datetime.now(timezone.utc) + timedelta(hours=1)
            perm = share_file(
                owner_id=alice.id,
                file_id=file_uuid,
                recipient_id=bob.id,
                permission_type="VIEW_DOWNLOAD",
                expires_at=future,
            )
            self.assertTrue(check_file_permission(bob.id, file_uuid, "VIEW"))

            # Simulate time passing by moving expires_at into the past while status is still ACTIVE
            perm.expires_at = datetime.now(timezone.utc) - timedelta(seconds=10)
            db.session.commit()

            self.assertFalse(check_file_permission(bob.id, file_uuid, "VIEW"))
            self.assertFalse(check_file_permission(bob.id, file_uuid, "DOWNLOAD"))

            expired_count = expire_stale_permissions()
            self.assertEqual(expired_count, 1)
            self.assertEqual(db.session.get(FilePermission, perm.id).permission_status, "EXPIRED")

    # ------------------------------------------------------------------
    # HTTP Routes, Authorization Matrix, Recipient Search & IDOR Tests
    # ------------------------------------------------------------------
    def test_routes_authorization_matrix_recipient_search_and_idor(self):
        # Unauthenticated denied
        self.assertEqual(self.client.get("/sharing/my-shared-files").status_code, 302)
        self.assertEqual(self.client.get("/sharing/users/search?q=bob").status_code, 302)

        self._register_and_login("alice", "alice@example.com")
        file_uuid = self._upload_pdf("quarterly.pdf")
        self._logout()

        self._register_and_login("bob", "bob@example.com")
        self._logout()

        self._register_and_login("charlie", "charlie@example.com")
        self._logout()

        # Alice searches for Bob (excludes Alice, hides sensitive fields)
        self._login("alice")
        r_search = self.client.get("/sharing/users/search?q=bo")
        self.assertEqual(r_search.status_code, 200)
        users_found = r_search.get_json()["users"]
        self.assertEqual(len(users_found), 1)
        self.assertEqual(users_found[0]["username"], "bob")
        self.assertNotIn("password_hash", users_found[0])
        self.assertNotIn("role", users_found[0])

        with self.app.app_context():
            bob_id = User.query.filter_by(username="bob").first().id

        # Alice shares with Bob (VIEW) via POST route
        tok = self._get_csrf(f"/sharing/files/{file_uuid}/permissions")
        r_share = self.client.post(
            f"/sharing/files/{file_uuid}/share",
            data={
                "csrf_token": tok,
                "recipient_id": str(bob_id),
                "permission_type": "VIEW",
            },
        )
        self.assertEqual(r_share.status_code, 302)

        with self.app.app_context():
            perm_id = FilePermission.query.filter_by(permission_status="ACTIVE").first().id
        self._logout()

        # Bob sees shared file and can view details (VIEW), cannot manage permissions
        self._login("bob")
        r_shared = self.client.get("/sharing/my-shared-files")
        self.assertEqual(r_shared.status_code, 200)
        self.assertIn(b"quarterly.pdf", r_shared.data)
        self.assertEqual(self.client.get(f"/files/{file_uuid}/details").status_code, 200)

        # Bob IDOR attempts on management, update, and revoke routes -> 403
        self.assertEqual(
            self.client.get(f"/sharing/files/{file_uuid}/permissions").status_code, 403
        )
        tok = self._get_csrf("/sharing/my-shared-files")
        self.assertEqual(
            self.client.post(
                f"/sharing/permissions/{perm_id}/update",
                data={"csrf_token": tok, "permission_type": "VIEW_DOWNLOAD"},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                f"/sharing/permissions/{perm_id}/revoke",
                data={"csrf_token": tok},
            ).status_code,
            403,
        )
        self._logout()

        # Charlie (unshared) denied metadata & sharing
        self._login("charlie")
        self.assertEqual(self.client.get(f"/files/{file_uuid}/details").status_code, 403)
        self._logout()

        # Alice updates Bob to DOWNLOAD-only -> Bob loses metadata view (/files/<uuid>/details -> 403)
        self._login("alice")
        tok = self._get_csrf(f"/sharing/files/{file_uuid}/permissions")
        self.client.post(
            f"/sharing/permissions/{perm_id}/update",
            data={"csrf_token": tok, "permission_type": "DOWNLOAD"},
        )
        self._logout()

        self._login("bob")
        self.assertEqual(self.client.get(f"/files/{file_uuid}/details").status_code, 403)
        r_shared_dl = self.client.get("/sharing/my-shared-files")
        self.assertNotIn(b"quarterly.pdf", r_shared_dl.data)
        self.assertIn(b"Restricted (Download-Only)", r_shared_dl.data)

        with self.app.app_context():
            self.assertTrue(is_file_owner(User.query.filter_by(username="alice").first().id, file_uuid))
            self.assertFalse(is_file_owner(bob_id, file_uuid))
            self.assertIsNotNone(
                SecurityEvent.query.filter_by(
                    event_type="UNAUTHORIZED_PERMISSION_MODIFICATION"
                ).first()
            )


if __name__ == "__main__":
    unittest.main()

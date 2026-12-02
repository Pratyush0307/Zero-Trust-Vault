"""Phase 2 database model, constraint, and relationship tests."""

import hashlib
import os
import unittest
from datetime import datetime, timedelta, timezone
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError

from app import create_app
from app.extensions import db
from app.models import (
    AuditLog,
    ExternalShareLink,
    File,
    FileKey,
    FilePermission,
    LoginAttempt,
    SecurityEvent,
    User,
)


class Phase2ModelTests(unittest.TestCase):
    """Verify all 8 SQLAlchemy models, constraints, and relationships."""

    def setUp(self):
        self.app = create_app("testing")
        self.ctx = self.app.app_context()
        self.ctx.push()
        db.create_all()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def _create_user(self, username="alice", email="alice@example.com", role="USER"):
        user = User(
            username=username,
            email=email,
            password_hash="$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA",
            full_name=f"{username.title()} User",
            role=role,
        )
        db.session.add(user)
        db.session.commit()
        return user

    def _create_file(self, owner):
        file_obj = File(
            owner_id=owner.id,
            original_filename="report.pdf",
            stored_filename="uuid-blob-001.enc",
            file_extension="pdf",
            mime_type="application/pdf",
            file_size=2048,
            storage_path="storage/uuid-blob-001.enc",
            nonce=os.urandom(12),
            authentication_tag=os.urandom(16),
            original_sha256="a" * 64,
        )
        db.session.add(file_obj)
        db.session.commit()
        return file_obj

    def test_database_connection_and_all_tables_exist(self):
        result = db.session.execute(text("SELECT 1")).scalar()
        self.assertEqual(result, 1)
        tables = set(inspect(db.engine).get_table_names())
        expected = {
            "users",
            "files",
            "file_permissions",
            "file_keys",
            "audit_logs",
            "external_share_links",
            "login_attempts",
            "security_events",
        }
        self.assertTrue(expected.issubset(tables))

    def test_user_defaults_timestamps_and_unique_constraints(self):
        u1 = self._create_user("alice", "alice@example.com")
        self.assertEqual(u1.role, "USER")
        self.assertEqual(u1.account_status, "ACTIVE")
        self.assertIsNotNone(u1.created_at)
        self.assertIsNotNone(u1.updated_at)

        # Duplicate username
        db.session.add(
            User(
                username="alice",
                email="alice2@example.com",
                password_hash="$argon2id$hash",
                full_name="Alice 2",
            )
        )
        with self.assertRaises(IntegrityError):
            db.session.commit()
        db.session.rollback()

        # Duplicate email
        db.session.add(
            User(
                username="alice2",
                email="alice@example.com",
                password_hash="$argon2id$hash",
                full_name="Alice 2",
            )
        )
        with self.assertRaises(IntegrityError):
            db.session.commit()
        db.session.rollback()

    def test_file_ownership_and_key_relationship(self):
        owner = self._create_user()
        f = self._create_file(owner)
        self.assertEqual(f.owner.id, owner.id)
        self.assertEqual(owner.owned_files.count(), 1)
        self.assertEqual(f.encryption_algorithm, "AES-256-GCM")
        self.assertEqual(f.file_status, "ACTIVE")

        fk = FileKey(
            file_id=f.id,
            wrapped_dek=os.urandom(48),
            wrapping_nonce=os.urandom(12),
            kek_version="v1",
            key_algorithm="AES-256-GCM-KEYWRAP",
        )
        db.session.add(fk)
        db.session.commit()
        self.assertEqual(f.keys.count(), 1)
        self.assertEqual(fk.file.id, f.id)

    def test_file_permissions_uniqueness_and_history_preservation(self):
        owner = self._create_user("owner", "owner@example.com")
        recipient = self._create_user("bob", "bob@example.com")
        f = self._create_file(owner)

        p1 = FilePermission(
            file_id=f.id,
            owner_id=owner.id,
            recipient_id=recipient.id,
            permission_type="VIEW",
        )
        db.session.add(p1)
        db.session.commit()
        self.assertEqual(recipient.received_permissions.count(), 1)

        # Duplicate active permission for same (file_id, recipient_id) must fail
        p_dup = FilePermission(
            file_id=f.id,
            owner_id=owner.id,
            recipient_id=recipient.id,
            permission_type="DOWNLOAD",
        )
        db.session.add(p_dup)
        with self.assertRaises(IntegrityError):
            db.session.commit()
        db.session.rollback()

        # Revoke p1 (active_marker -> None) and re-grant; history is preserved
        p1.permission_status = "REVOKED"
        p1.revoked_at = datetime.now(timezone.utc)
        p1.active_marker = None
        db.session.commit()

        p2 = FilePermission(
            file_id=f.id,
            owner_id=owner.id,
            recipient_id=recipient.id,
            permission_type="VIEW_DOWNLOAD",
        )
        db.session.add(p2)
        db.session.commit()
        self.assertEqual(f.permissions.count(), 2)

    def test_audit_log_external_link_login_attempt_and_security_event(self):
        owner = self._create_user()
        f = self._create_file(owner)

        # AuditLog (authenticated & unauthenticated)
        log1 = AuditLog(
            user_id=owner.id,
            action="FILE_UPLOADED",
            resource_type="FILE",
            resource_id=f.file_uuid,
            ip_address="127.0.0.1",
            user_agent="pytest-agent",
            event_details='{"filename":"report.pdf"}',
            previous_hash="0" * 64,
            current_hash="1" * 64,
        )
        log2 = AuditLog(
            user_id=None,
            action="EXTERNAL_ACCESS_DENIED",
            resource_type="EXTERNAL_LINK",
            resource_id="unknown",
            ip_address="192.0.2.1",
            event_details='{"reason":"invalid_token"}',
            previous_hash="1" * 64,
            current_hash="2" * 64,
        )
        db.session.add_all([log1, log2])
        db.session.commit()
        self.assertEqual(owner.audit_logs.count(), 1)

        # ExternalShareLink (stores token hash, not plaintext token)
        raw_token = "secret-raw-token-never-stored"
        token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
        link = ExternalShareLink(
            file_id=f.id,
            created_by=owner.id,
            token_hash=token_hash,
            permission_type="VIEW",
            expires_at=datetime.now(timezone.utc) + timedelta(hours=24),
            max_access_count=5,
        )
        db.session.add(link)
        db.session.commit()
        self.assertEqual(link.access_count, 0)
        self.assertFalse(link.is_revoked)

        # LoginAttempt
        attempt = LoginAttempt(
            email="alice@example.com",
            ip_address="127.0.0.1",
            success=False,
            user_agent="Mozilla/5.0",
        )
        db.session.add(attempt)
        db.session.commit()
        self.assertIsNotNone(attempt.attempted_at)

        # SecurityEvent
        sec_event = SecurityEvent(
            user_id=owner.id,
            event_type="INTEGRITY_MISMATCH",
            severity="CRITICAL",
            description="Simulated integrity alert test",
            source_ip="127.0.0.1",
            resource_type="FILE",
            resource_id=f.file_uuid,
        )
        db.session.add(sec_event)
        db.session.commit()
        self.assertEqual(sec_event.event_status, "OPEN")

    def test_no_plaintext_secret_columns_in_schema(self):
        inspector = inspect(db.engine)
        user_cols = {c["name"] for c in inspector.get_columns("users")}
        key_cols = {c["name"] for c in inspector.get_columns("file_keys")}
        link_cols = {c["name"] for c in inspector.get_columns("external_share_links")}

        self.assertNotIn("password", user_cols)
        self.assertIn("password_hash", user_cols)
        self.assertNotIn("dek", key_cols)
        self.assertNotIn("kek", key_cols)
        self.assertIn("wrapped_dek", key_cols)
        self.assertNotIn("token", link_cols)
        self.assertIn("token_hash", link_cols)


if __name__ == "__main__":
    unittest.main()

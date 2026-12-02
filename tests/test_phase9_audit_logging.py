"""Phase 9 tests for audit creation, sanitization, append-only guard, and concurrency."""

from concurrent.futures import ThreadPoolExecutor
import os
import tempfile
import unittest

from app import create_app
from app.extensions import db
from app.models import AuditLog
from app.security.audit import GENESIS_HASH, AuditError, append_audit_event, verify_audit_chain
from app.security.audit.retention_service import forbid_audit_mutation


class Phase9AuditLoggingTests(unittest.TestCase):
    """Verify hash-chained audit record creation, privacy sanitization, and concurrency."""

    def setUp(self):
        self.app = create_app("testing")
        with self.app.app_context():
            db.create_all()

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.drop_all()

    def test_audit_creation_sequence_linkage_and_privacy_sanitization(self):
        with self.app.app_context():
            e1 = append_audit_event(
                user_id=None,
                action="USER_REGISTERED",
                resource_type="USER",
                resource_id="1",
                ip_address="127.0.0.1",
                user_agent="pytest",
                details={
                    "username": "alice",
                    "password": "PlainPassword123!",
                    "dek": "secret-dek",
                    "kek": "secret-kek",
                    "token": "secret-token",
                    "otp": "123456",
                    "nested": {"secret_key": "top-secret"},
                },
            )
            e2 = append_audit_event(
                user_id=None,
                action="LOGIN_SUCCESS",
                resource_type="USER",
                resource_id="1",
                ip_address="127.0.0.1",
                user_agent="pytest",
                details={"role": "USER"},
            )

            self.assertEqual(e1.sequence_number, 1)
            self.assertEqual(e1.previous_hash, GENESIS_HASH)
            self.assertEqual(e2.sequence_number, 2)
            self.assertEqual(e2.previous_hash, e1.current_hash)
            self.assertIsNotNone(e1.created_at)

            # Sensitive fields must be redacted
            for forbidden in ("PlainPassword123!", "secret-dek", "secret-kek", "secret-token", "123456", "top-secret"):
                self.assertNotIn(forbidden, e1.event_details)
            self.assertIn("[REDACTED]", e1.event_details)

            with self.assertRaises(AuditError):
                forbid_audit_mutation()

    def test_concurrent_audit_appends_preserve_sequence_and_chain(self):
        # Use a file-backed SQLite DB so multiple threads share the same database
        fd, db_path = tempfile.mkstemp(prefix="sfs_p9_conc_", suffix=".db")
        os.close(fd)
        try:
            conc_app = create_app("testing")
            conc_app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{db_path}"
            with conc_app.app_context():
                db.create_all()

            def _worker(idx: int):
                with conc_app.app_context():
                    append_audit_event(
                        user_id=None,
                        action="CONCURRENT_EVENT",
                        resource_type="TEST",
                        resource_id=str(idx),
                        details={"idx": idx},
                    )

            with ThreadPoolExecutor(max_workers=4) as pool:
                list(pool.map(_worker, range(12)))

            with conc_app.app_context():
                res = verify_audit_chain()
                self.assertTrue(res["valid"])
                self.assertEqual(res["checked_records"], 12)
                seqs = [r.sequence_number for r in AuditLog.query.order_by(AuditLog.sequence_number.asc()).all()]
                self.assertEqual(seqs, list(range(1, 13)))
                db.session.remove()
                conc_app.extensions["sqlalchemy"].engine.dispose()
        finally:
            if os.path.exists(db_path):
                os.remove(db_path)


if __name__ == "__main__":
    unittest.main()

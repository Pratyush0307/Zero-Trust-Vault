"""Phase 9 tests for audit hash-chain tamper detection and HMAC checkpoints."""

import base64
import os
import unittest
from unittest.mock import patch

from app import create_app
from app.extensions import db
from app.models import AuditCheckpoint, AuditLog
from app.security.audit import (
    CheckpointError,
    append_audit_event,
    create_checkpoint,
    verify_audit_chain,
    verify_checkpoint_signature,
)


class Phase9AuditIntegrityTests(unittest.TestCase):
    """Verify detection of modification, deletion, insertion, reordering, and checkpoints."""

    def setUp(self):
        self.cp_key_b64 = base64.b64encode(os.urandom(32)).decode("ascii")
        self.app = create_app("testing")
        self.app.config["AUDIT_CHECKPOINT_ENABLED"] = False
        with self.app.app_context():
            db.create_all()

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.drop_all()

    def _seed_chain(self, count: int = 4) -> list[int]:
        ids = []
        for i in range(count):
            row = append_audit_event(
                user_id=None,
                action="TEST_EVENT",
                resource_type="FILE",
                resource_id=f"file-{i}",
                details={"step": i},
            )
            ids.append(row.id)
        return ids

    def test_valid_chain_and_tamper_detection_scenarios(self):
        with self.app.app_context():
            ids = self._seed_chain(4)
            ok = verify_audit_chain()
            self.assertTrue(ok["valid"])
            self.assertEqual(ok["checked_records"], 4)
            self.assertEqual(ok["checkpoint_status"], "UNANCHORED_VALID")

            # 1. Modified event_details -> EVENT_HASH_MISMATCH
            row2 = db.session.get(AuditLog, ids[1])
            orig_details = row2.event_details
            row2.event_details = '{"step":999}'
            db.session.commit()
            res = verify_audit_chain()
            self.assertFalse(res["valid"])
            self.assertEqual(res["first_invalid_sequence"], 2)
            self.assertEqual(res["reason"], "EVENT_HASH_MISMATCH")
            row2.event_details = orig_details
            db.session.commit()

            # 2. Modified current_hash -> EVENT_HASH_MISMATCH on row 2
            orig_hash = row2.current_hash
            row2.current_hash = "f" * 64
            db.session.commit()
            res = verify_audit_chain()
            self.assertFalse(res["valid"])
            self.assertEqual(res["first_invalid_sequence"], 2)
            self.assertEqual(res["reason"], "EVENT_HASH_MISMATCH")
            row2.current_hash = orig_hash
            db.session.commit()

            # 3. Modified previous_hash -> PREVIOUS_HASH_MISMATCH
            row3 = db.session.get(AuditLog, ids[2])
            orig_prev = row3.previous_hash
            row3.previous_hash = "a" * 64
            db.session.commit()
            res = verify_audit_chain()
            self.assertFalse(res["valid"])
            self.assertEqual(res["first_invalid_sequence"], 3)
            self.assertEqual(res["reason"], "PREVIOUS_HASH_MISMATCH")
            row3.previous_hash = orig_prev
            db.session.commit()

            # 4. Reordered sequence numbers -> SEQUENCE_CONTINUITY_ERROR
            row2.sequence_number = 99
            db.session.commit()
            res = verify_audit_chain()
            self.assertFalse(res["valid"])
            self.assertEqual(res["reason"], "SEQUENCE_CONTINUITY_ERROR")
            row2.sequence_number = 2
            db.session.commit()

            # 5. Deleted middle record -> SEQUENCE_CONTINUITY_ERROR
            db.session.delete(row2)
            db.session.commit()
            res = verify_audit_chain()
            self.assertFalse(res["valid"])
            self.assertEqual(res["first_invalid_sequence"], 3)
            self.assertEqual(res["reason"], "SEQUENCE_CONTINUITY_ERROR")

    def test_checkpoint_signing_and_tamper_detection(self):
        with self.app.app_context():
            self._seed_chain(3)
            last_row = AuditLog.query.order_by(AuditLog.sequence_number.desc()).first()

            with patch.dict(os.environ, {"AUDIT_CHECKPOINT_KEY_BASE64": self.cp_key_b64}):
                cp = create_checkpoint(
                    sequence_number=last_row.sequence_number,
                    last_event_hash=last_row.current_hash,
                )
                self.assertTrue(verify_checkpoint_signature(cp))

                res = verify_audit_chain()
                self.assertTrue(res["valid"])
                self.assertEqual(res["checkpoint_status"], "ANCHORED_VALID")

                # Tamper checkpoint signature
                orig_sig = cp.signature
                cp.signature = "0" * 64
                db.session.commit()
                self.assertFalse(verify_checkpoint_signature(cp))
                res_bad = verify_audit_chain()
                self.assertFalse(res_bad["valid"])
                self.assertEqual(res_bad["reason"], "CHECKPOINT_SIGNATURE_INVALID")
                cp.signature = orig_sig
                db.session.commit()

            # Wrong signing key fails verification
            wrong_key = base64.b64encode(os.urandom(32)).decode("ascii")
            with patch.dict(os.environ, {"AUDIT_CHECKPOINT_KEY_BASE64": wrong_key}):
                self.assertFalse(verify_checkpoint_signature(cp))

            # Missing key raises CheckpointError
            with patch.dict(os.environ, {"AUDIT_CHECKPOINT_KEY_BASE64": ""}, clear=False):
                self.app.config["AUDIT_CHECKPOINT_KEY_BASE64"] = ""
                with self.assertRaises(CheckpointError):
                    verify_checkpoint_signature(cp)


if __name__ == "__main__":
    unittest.main()

"""Phase 11 cryptographic validation and local performance benchmark tests."""

import os
import time
import unittest

from app import create_app
from app.extensions import db
from app.security.audit import append_audit_event, verify_audit_chain
from app.security.crypto import (
    build_file_aad,
    build_wrapping_aad,
    calculate_sha256,
    decrypt_and_verify,
    encrypt_data,
    generate_dek,
    wrap_dek,
)


class Phase11CryptoAndPerfTests(unittest.TestCase):
    """Verify cryptographic matrix and record bounded local performance timings."""

    def test_bounded_encryption_decryption_and_audit_chain_timings(self):
        kek = generate_dek()
        dek = generate_dek()
        enc_aad = build_file_aad(file_id="perf-1", owner_id=1, encryption_version=1)
        wrap_aad = build_wrapping_aad(file_id="perf-1", kek_version="1", key_version=1)

        for size_bytes in (10 * 1024, 256 * 1024, 1024 * 1024, 5 * 1024 * 1024):
            payload = os.urandom(size_bytes)
            t0 = time.perf_counter()
            digest = calculate_sha256(payload)
            ct, enc_nonce = encrypt_data(payload, dek, aad=enc_aad)
            wdek, wrap_nonce = wrap_dek(dek, kek, aad=wrap_aad)
            t_enc = time.perf_counter() - t0

            t1 = time.perf_counter()
            recovered = decrypt_and_verify(
                ciphertext=ct,
                wrapped_dek=wdek,
                encryption_nonce=enc_nonce,
                wrapping_nonce=wrap_nonce,
                expected_sha256=digest,
                kek=kek,
                encryption_aad=enc_aad,
                wrapping_aad=wrap_aad,
            )
            t_dec = time.perf_counter() - t1

            self.assertEqual(recovered, payload)
            self.assertLess(t_enc, 5.0)
            self.assertLess(t_dec, 5.0)

        # Audit chain append & verification timing (50 events)
        app = create_app("testing")
        app.config["AUDIT_CHECKPOINT_ENABLED"] = False
        with app.app_context():
            db.create_all()
            t2 = time.perf_counter()
            for i in range(50):
                append_audit_event(
                    user_id=None,
                    action="PERF_EVENT",
                    resource_type="BENCH",
                    resource_id=str(i),
                    details={"i": i},
                )
            t_append = time.perf_counter() - t2

            t3 = time.perf_counter()
            res = verify_audit_chain()
            t_verify = time.perf_counter() - t3

            self.assertTrue(res["valid"])
            self.assertEqual(res["checked_records"], 50)
            self.assertLess(t_append, 10.0)
            self.assertLess(t_verify, 5.0)
            db.session.remove()
            db.drop_all()


if __name__ == "__main__":
    unittest.main()

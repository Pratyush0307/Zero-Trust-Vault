"""Phase 4 cryptographic engine tests (AES-256-GCM, DEK/KEK wrapping, SHA-256)."""

import io
import json
import os
import unittest
from unittest.mock import patch

from app.security.crypto import (
    AES_KEY_SIZE_BYTES,
    GCM_NONCE_SIZE_BYTES,
    AuthenticationError,
    DecryptionError,
    EnvKEKProvider,
    IntegrityError,
    InvalidKeyError,
    KeyManagementError,
    build_file_aad,
    build_wrapping_aad,
    calculate_sha256,
    calculate_sha256_stream,
    combine_ciphertext_and_tag,
    decode_kek_base64,
    decrypt_and_verify,
    decrypt_data,
    encrypt_data,
    generate_dek,
    generate_kek_base64,
    generate_nonce,
    split_ciphertext_and_tag,
    unwrap_dek,
    verify_sha256,
    wrap_dek,
)


class Phase4CryptoTests(unittest.TestCase):
    """Verify AES-256-GCM, envelope wrapping, KEK management, and SHA-256."""

    # ------------------------------------------------------------------
    # Key & Nonce Generation
    # ------------------------------------------------------------------
    def test_dek_and_nonce_generation(self):
        dek1 = generate_dek()
        dek2 = generate_dek()
        self.assertEqual(len(dek1), AES_KEY_SIZE_BYTES)
        self.assertEqual(len(dek2), AES_KEY_SIZE_BYTES)
        self.assertNotEqual(dek1, dek2)

        n1 = generate_nonce()
        n2 = generate_nonce()
        self.assertEqual(len(n1), GCM_NONCE_SIZE_BYTES)
        self.assertEqual(len(n2), GCM_NONCE_SIZE_BYTES)
        self.assertNotEqual(n1, n2)

    # ------------------------------------------------------------------
    # AES-256-GCM Encryption & Decryption
    # ------------------------------------------------------------------
    def test_aes_gcm_round_trip_empty_binary_and_large(self):
        dek = generate_dek()
        aad = build_file_aad(file_id="uuid-1", owner_id=42, encryption_version=1)

        for sample in (b"", b"\x00\xff\x10\x20binary-blob", os.urandom(2 * 1024 * 1024)):
            ct, nonce = encrypt_data(sample, dek, aad=aad)
            recovered = decrypt_data(ct, dek, nonce, aad=aad)
            self.assertEqual(recovered, sample)

            body, tag = split_ciphertext_and_tag(ct)
            self.assertEqual(len(tag), 16)
            self.assertEqual(combine_ciphertext_and_tag(body, tag), ct)

    def test_aes_gcm_rejects_tampering_and_mismatches(self):
        dek = generate_dek()
        wrong_dek = generate_dek()
        plaintext = b"Confidential zero-trust payload"
        aad = build_file_aad(file_id="uuid-1", owner_id=7, encryption_version=1)
        ct, nonce = encrypt_data(plaintext, dek, aad=aad)

        # Wrong key
        with self.assertRaises(AuthenticationError):
            decrypt_data(ct, wrong_dek, nonce, aad=aad)

        # Invalid key length
        with self.assertRaises(InvalidKeyError):
            decrypt_data(ct, b"short-key", nonce, aad=aad)

        # Wrong nonce
        with self.assertRaises(AuthenticationError):
            decrypt_data(ct, dek, generate_nonce(), aad=aad)

        # Modified ciphertext body
        tampered_ct = bytearray(ct)
        tampered_ct[0] ^= 0xFF
        with self.assertRaises(AuthenticationError):
            decrypt_data(bytes(tampered_ct), dek, nonce, aad=aad)

        # Modified authentication tag (last byte)
        tampered_tag = bytearray(ct)
        tampered_tag[-1] ^= 0xFF
        with self.assertRaises(AuthenticationError):
            decrypt_data(bytes(tampered_tag), dek, nonce, aad=aad)

        # Incorrect AAD
        wrong_aad = build_file_aad(file_id="uuid-1", owner_id=999, encryption_version=1)
        with self.assertRaises(AuthenticationError):
            decrypt_data(ct, dek, nonce, aad=wrong_aad)

    # ------------------------------------------------------------------
    # DEK Wrapping & Unwrapping
    # ------------------------------------------------------------------
    def test_dek_wrapping_and_tamper_rejection(self):
        dek = generate_dek()
        kek = generate_dek()
        wrong_kek = generate_dek()
        wrap_aad = build_wrapping_aad(file_id="uuid-1", kek_version="1", key_version=1)

        wrapped, wrap_nonce = wrap_dek(dek, kek, aad=wrap_aad)
        self.assertNotEqual(wrapped, dek)
        self.assertEqual(len(wrap_nonce), GCM_NONCE_SIZE_BYTES)
        self.assertEqual(unwrap_dek(wrapped, kek, wrap_nonce, aad=wrap_aad), dek)

        with self.assertRaises(AuthenticationError):
            unwrap_dek(wrapped, wrong_kek, wrap_nonce, aad=wrap_aad)

        tampered_wrapped = bytearray(wrapped)
        tampered_wrapped[0] ^= 0x01
        with self.assertRaises(AuthenticationError):
            unwrap_dek(bytes(tampered_wrapped), kek, wrap_nonce, aad=wrap_aad)

        with self.assertRaises(AuthenticationError):
            unwrap_dek(wrapped, kek, generate_nonce(), aad=wrap_aad)

        wrong_wrap_aad = build_wrapping_aad(file_id="uuid-2", kek_version="1", key_version=1)
        with self.assertRaises(AuthenticationError):
            unwrap_dek(wrapped, kek, wrap_nonce, aad=wrong_wrap_aad)

    # ------------------------------------------------------------------
    # SHA-256 Integrity
    # ------------------------------------------------------------------
    def test_sha256_hashing_streaming_and_verification(self):
        data = b"A" * 200000 + b"B" * 50000
        digest = calculate_sha256(data)
        self.assertEqual(len(digest), 64)
        self.assertEqual(digest, calculate_sha256(data))
        self.assertNotEqual(digest, calculate_sha256(data + b"!"))

        stream_digest = calculate_sha256_stream(io.BytesIO(data), chunk_size=4096)
        self.assertEqual(stream_digest, digest)

        self.assertTrue(verify_sha256(data, digest))
        self.assertFalse(verify_sha256(data + b"x", digest))
        with self.assertRaises(IntegrityError):
            verify_sha256(data, "not-a-valid-hex-hash")

    # ------------------------------------------------------------------
    # Complete Envelope Workflow & Failure Scenarios
    # ------------------------------------------------------------------
    def test_complete_envelope_encrypt_and_decrypt_and_verify(self):
        kek = generate_dek()
        dek = generate_dek()
        plaintext = b"Top-secret engineering blueprint \x00\x01\x02"
        enc_aad = build_file_aad(file_id="file-123", owner_id=1, encryption_version=1)
        wrap_aad = build_wrapping_aad(file_id="file-123", kek_version="1", key_version=1)

        expected_sha256 = calculate_sha256(plaintext)
        ciphertext, enc_nonce = encrypt_data(plaintext, dek, aad=enc_aad)
        wrapped_dek, wrap_nonce = wrap_dek(dek, kek, aad=wrap_aad)

        recovered = decrypt_and_verify(
            ciphertext=ciphertext,
            wrapped_dek=wrapped_dek,
            encryption_nonce=enc_nonce,
            wrapping_nonce=wrap_nonce,
            expected_sha256=expected_sha256,
            kek=kek,
            encryption_aad=enc_aad,
            wrapping_aad=wrap_aad,
        )
        self.assertEqual(recovered, plaintext)

        # Wrong SHA-256 fails closed with IntegrityError
        with self.assertRaises(IntegrityError):
            decrypt_and_verify(
                ciphertext=ciphertext,
                wrapped_dek=wrapped_dek,
                encryption_nonce=enc_nonce,
                wrapping_nonce=wrap_nonce,
                expected_sha256="0" * 64,
                kek=kek,
                encryption_aad=enc_aad,
                wrapping_aad=wrap_aad,
            )

        # Corrupted ciphertext fails closed with AuthenticationError
        bad_ct = bytearray(ciphertext)
        bad_ct[5] ^= 0xFF
        with self.assertRaises(AuthenticationError):
            decrypt_and_verify(
                ciphertext=bytes(bad_ct),
                wrapped_dek=wrapped_dek,
                encryption_nonce=enc_nonce,
                wrapping_nonce=wrap_nonce,
                expected_sha256=expected_sha256,
                kek=kek,
                encryption_aad=enc_aad,
                wrapping_aad=wrap_aad,
            )

    # ------------------------------------------------------------------
    # KEK Provider & Versioning
    # ------------------------------------------------------------------
    def test_kek_provider_validation_and_versioning(self):
        k1 = generate_kek_base64()
        k2 = generate_kek_base64()

        with patch.dict(
            os.environ,
            {
                "KEK_BASE64": k2,
                "KEK_VERSION": "2",
                "KEK_KEYS_JSON": json.dumps({"1": k1, "2": k2}),
            },
            clear=True,
        ):
            provider = EnvKEKProvider()
            self.assertEqual(provider.get_active_version(), "2")
            self.assertEqual(provider.get_kek(), decode_kek_base64(k2))
            self.assertEqual(provider.get_kek("1"), decode_kek_base64(k1))
            with self.assertRaises(KeyManagementError):
                provider.get_kek("99")

        # Missing KEK fails securely
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(KeyManagementError):
                EnvKEKProvider()

        # Invalid Base64 fails securely
        with self.assertRaises(KeyManagementError):
            decode_kek_base64("not!valid!base64!")

        # Wrong key length (16 bytes instead of 32) fails securely
        import base64

        short_b64 = base64.b64encode(os.urandom(16)).decode("ascii")
        with self.assertRaises(KeyManagementError):
            decode_kek_base64(short_b64)


if __name__ == "__main__":
    unittest.main()

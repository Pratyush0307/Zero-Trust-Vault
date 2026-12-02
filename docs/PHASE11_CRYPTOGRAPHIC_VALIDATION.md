# Phase 11 — Cryptographic Validation Report

| Requirement | Verified Implementation | Test Evidence |
| :--- | :--- | :--- |
| **Cipher** | AES-256-GCM (`AESGCM`) | `test_phase4_crypto.py` |
| **DEK Length & Uniqueness** | 256-bit (`os.urandom(32)`), unique per file | `test_dek_and_nonce_generation`, `test_phase11_integration.py` |
| **Nonce Length & Uniqueness** | 96-bit (`os.urandom(12)`), separate for file & DEK wrap | `test_dek_and_nonce_generation`, `test_phase5_upload.py` |
| **Auth Tag & AAD** | 128-bit GCM tag + canonical sorted JSON AAD | `test_aes_gcm_rejects_tampering_and_mismatches` |
| **KEK Separation** | `EnvKEKProvider` (outside MySQL), strict Base64 32-byte check | `test_kek_provider_validation_and_versioning` |
| **Integrity** | `SHA-256` + `hmac.compare_digest` before plaintext release | `test_tampering_kek_errors_and_missing_storage_fail_closed` |

- **Distinction:** Encryption (AES-256-GCM) provides confidentiality + authenticity; SHA-256 verifies integrity against stored digests; hash chaining provides tamper-evidence, not physical immutability.

# Cryptographic Architecture — Server-Side Envelope Encryption

## 1. Architectural Overview

This system implements **server-side envelope encryption**, **not** end-to-end encryption (E2EE). The trusted Flask backend performs encryption and decryption during authorized requests using a Key Encryption Key (KEK) loaded from outside the MySQL database.

```mermaid
flowchart LR
    Plain["Original Plaintext"] -->|"SHA-256"| Hash["original_sha256 (MySQL files)"]
    DEK["Unique 256-bit DEK (os.urandom(32))"] -->|"AES-256-GCM + 96-bit Nonce + AAD"| CT["Ciphertext + 128-bit Tag"]
    Plain -->|"AES-256-GCM"| CT
    KEK["External KEK (Env / KMS)"] -->|"AES-256-GCM + Wrap Nonce + Wrap AAD"| WDEK["wrapped_dek (MySQL file_keys)"]
    DEK -->|"Wrapped by KEK"| WDEK
    CT -->|"Stored outside web root"| Disk["storage/<uuid>.enc"]
```

## 2. Core Primitives & Standards

| Component | Standard / Parameter | Implementation |
| :--- | :--- | :--- |
| **Symmetric Cipher** | AES-256-GCM (256-bit key, 96-bit nonce, 128-bit auth tag) | `cryptography.hazmat.primitives.ciphers.aead.AESGCM` |
| **CSPRNG** | OS-level CSPRNG | `os.urandom(32)` (DEK), `os.urandom(12)` (nonces) |
| **DEK Wrapping** | AES-256-GCM with separate 96-bit `wrapping_nonce` | `app/security/crypto/key_wrapping.py` |
| **Integrity Digest** | SHA-256 (64-char hex) + constant-time `hmac.compare_digest` | `app/security/crypto/integrity.py` |
| **AAD Serialization** | Canonical sorted JSON (`file_id`, `owner_id`, `encryption_version`) | `app/security/crypto/aad.py` |

## 3. Authenticated Decryption & Fail-Closed Workflow

```mermaid
flowchart TD
    Start["Ciphertext + Wrapped DEK + Nonces + Expected SHA-256"] --> LoadKEK["Load KEK for kek_version"]
    LoadKEK --> Unwrap["Unwrap DEK (AES-256-GCM + wrapping_aad)"]
    Unwrap -->|InvalidTag| FailAuth["Raise AuthenticationError (Fail Closed)"]
    Unwrap -->|OK| Decrypt["Decrypt Ciphertext (AES-256-GCM + file_aad)"]
    Decrypt -->|InvalidTag| FailAuth
    Decrypt -->|OK| HashCheck["Recalculate SHA-256 & Constant-Time Compare"]
    HashCheck -->|Mismatch| FailInt["Raise IntegrityError (Fail Closed)"]
    HashCheck -->|Match| ReturnPlain["Return Verified Plaintext"]
```

- **Fail-Closed Guarantee:** Plaintext is never returned if DEK unwrapping, GCM tag verification, AAD binding, or SHA-256 verification fails.
- **Separation of Concerns:** `AuthenticationError` (GCM tag/AAD failure) is distinguished internally from `IntegrityError` (SHA-256 mismatch), without leaking cryptographic internals to end users.

## 4. KEK Management, Versioning & Rotation Readiness

- **Development KEK Setup:** Generate a 256-bit Base64 key using:
  ```powershell
  .\venv\Scripts\python.exe scripts\generate_kek.py
  ```
  Store `KEK_BASE64` and `KEK_VERSION=1` in `.env` (never committed to Git, never stored in MySQL).
- **Strict Validation:** `EnvKEKProvider` strictly validates Base64 and enforces an exact 32-byte decoded key. Missing, malformed, or wrong-length KEKs raise `KeyManagementError` (no silent fallback).
- **Key Versioning:** `file_keys.kek_version` identifies which KEK version wrapped each DEK. `EnvKEKProvider` supports `KEK_KEYS_JSON` for retaining historical KEK versions so older files remain decryptable after KEK rotation.
- **Production KMS Integration:** Implement a new subclass of `KEKProvider` (e.g., AWS KMS, Azure Key Vault, or HashiCorp Vault) without changing encryption/decryption callers.

## 5. Security Limitations

1. **Server-Side Trust Boundary:** Because the Flask server accesses the KEK to wrap/unwrap DEKs, runtime memory compromise of the application server can expose active KEKs.
2. **SHA-256 vs. Authenticity:** SHA-256 verifies data integrity against a stored digest but does not independently provide authenticity; authenticity is enforced by AES-256-GCM tags and AAD.
3. **Python Memory Immutability:** Python `bytes` objects are immutable and garbage-collected rather than deterministically zeroed in RAM.
4. **KEK Rotation:** Rotation must retain historical KEKs or re-wrap existing `file_keys` rows to preserve access to older encrypted files.

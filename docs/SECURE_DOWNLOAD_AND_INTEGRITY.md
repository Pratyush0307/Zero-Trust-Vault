# Secure File Download, Decryption & Integrity Verification

## 1. Architecture Overview
All file downloads—both internal (`/files/<file_uuid>/download`) and external (`/external-share/<token>/download`)—enforce **Zero-Trust authorization before any key unwrap or ciphertext read**, and **fail-closed cryptographic verification before any plaintext is released**.

```mermaid
flowchart TD
    Req["Download Request"] --> Auth["1. Centralized Download Authorization"]
    Auth -->|Denied| Deny["403 / 404 + Audit Log"]
    Auth -->|Allowed| Storage["2. Resolve Private Storage Path & Read Ciphertext"]
    Storage -->|Missing| Missing["404 + FILE_STORAGE_MISSING"]
    Storage -->|OK| Key["3. Load Active FileKey & KEK Version"]
    Key -->|Unavailable| KeyErr["500 + FILE_KEY_UNAVAILABLE"]
    Key -->|OK| Decrypt["4. Unwrap DEK + AES-256-GCM Decrypt (with Canonical AAD)"]
    Decrypt -->|InvalidTag| AuthFail["500 + CRITICAL FILE_AUTHENTICATION_TAG_FAILED"]
    Decrypt -->|OK| SHA["5. Recalculate SHA-256 & Constant-Time Compare"]
    SHA -->|Mismatch| IntFail["500 + CRITICAL FILE_INTEGRITY_VERIFICATION_FAILED"]
    SHA -->|Match| Serve["6. Serve Attachment (nosniff, no-store, no-cache)"]
```

## 2. Authorization & Access-Count Semantics
- **Internal (`authorize_file_download`):** Uses Phase 6 `check_file_permission(user_id, file_uuid, "DOWNLOAD")`. `VIEW`-only recipients, unshared users, expired/revoked permissions, and anonymous callers are denied (`403`/`302`).
- **External (`authorize_file_download`):** Uses Phase 7 `validate_external_share_link()`, verifies `DOWNLOAD`/`VIEW_DOWNLOAD` permission, and enforces session-backed password verification (`session["ext_auth"]`) when `requires_password` is enabled.
- **No Double-Counting:** Visiting `/external-share/<token>` or `/verify-password` records 1 access in `session["ext_auth"]`; clicking Download consumes that slot without double-counting. Direct `/download` calls consume 1 access **only after** decryption and SHA-256 verification succeed.

## 3. Fail-Closed Plaintext & Memory Strategy
- Plaintext is decrypted in memory (bounded by `MAX_CONTENT_LENGTH` = 25 MB) via `decrypt_and_verify()` and served directly via `io.BytesIO` without writing plaintext temporary files to disk.
- Response headers: `Content-Disposition: attachment; filename="..."`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `Pragma: no-cache`.

## 4. Security Limitations
- **Server-Side Envelope Encryption:** The Flask backend holds the KEK and decrypted plaintext in memory during authorized downloads.
- **Whole-Buffer Decryption:** Bounded to 25 MB in memory rather than chunked streaming so unauthenticated plaintext is never streamed before tag verification.

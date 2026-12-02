# Secure File Upload & Encrypted Storage Architecture

## 1. Upload & Storage Overview
Uploaded files are validated, hashed, and encrypted **in memory before any permanent disk write**, using the Phase 4 AES-256-GCM envelope encryption engine. Only ciphertext is written to `PRIVATE_STORAGE_PATH` (`instance/encrypted_storage` by default), which resides outside `app/static/` and is excluded from Git via `.gitignore`.

## 2. Upload Validation (`app/storage/validators.py`)
- **Filename & Path Security:** Rejects missing/empty filenames, filenames > 255 chars, path separators (`/`, `\`), `..`, and null bytes; sanitizes display names via `werkzeug.utils.secure_filename`.
- **Size Limit:** Enforced via `MAX_CONTENT_LENGTH` (default `26214400` bytes / 25 MB; HTTP `413` on overshoot) and explicit empty-file rejection.
- **Allowlist & Content Signatures:** Conservative allowlist (`pdf,txt,docx,xlsx,csv,png,jpg,jpeg`) verified against both extension, blocked active MIME types (`text/html`, `image/svg+xml`, executables, JS), and file magic bytes (`%PDF-`, PNG header, JPEG SOI, ZIP `PK` for OOXML, UTF-8 without null bytes for `txt`/`csv`).

## 3. Encrypted Upload Workflow (`app/storage/file_service.py`)
1. Record `FILE_UPLOAD_INITIATED` audit event.
2. Validate file; on failure record `FILE_VALIDATION_REJECTED`.
3. Generate `file_uuid` (UUIDv4) and opaque `stored_filename` (`<uuid_hex>.enc`).
4. Load active KEK from `EnvKEKProvider` and generate a unique 256-bit DEK (`generate_dek()`).
5. Compute `original_sha256` over plaintext.
6. Build canonical `file_aad` (`file_uuid`, `owner_id`, `encryption_version=1`) and encrypt with `encrypt_data()`; split `(ct_body, auth_tag)`.
7. Build `wrapping_aad` (`file_uuid`, `kek_version`, `key_version=1`) and wrap DEK with `wrap_dek()`.
8. Write `ct_body` to a temporary `.tmp_<uuid>` file in `PRIVATE_STORAGE_PATH` (`os.fsync`).
9. Stage `File` and `FileKey` rows in MySQL (`db.session.flush()`).
10. Atomically move temp file to `<stored_filename>` (`os.replace`) and `db.session.commit()`.
11. On any failure, roll back DB transaction, delete temp/final files via `cleanup_file()`, and record `FILE_UPLOAD_FAILED` + `STORAGE_FAILURE` (`SecurityEvent`).

## 4. Ownership & IDOR Prevention (`app/uploads/routes.py`)
- All routes (`GET /files`, `GET/POST /files/upload`, `GET /files/<file_uuid>/details`) require authentication (`@login_required`).
- `owner_id` is always derived from `current_user.id`, never from form fields.
- `/files` lists only `owner_id == current_user.id` and `file_status == "ACTIVE"`.
- `/files/<file_uuid>/details` validates UUID format, enforces ownership (`403` + `IDOR_FILE_METADATA_ATTEMPT` security event for non-owners), and never exposes `storage_path`, `wrapped_dek`, `nonce`, or `authentication_tag`.

## 5. Known Limitations & Memory Strategy
- Because `cryptography`'s `AESGCM` is a one-shot API, uploads are bounded to `MAX_CONTENT_LENGTH` (25 MB) in memory rather than chunked streaming.
- Crash-recovery between `os.replace()` and `db.session.commit()` relies on compensating rollback/cleanup; an unexpected hard power loss in that microsecond window could leave an unreferenced `.enc` file on disk (which would not be reachable by any user).

## 6. Configuration & Manual Verification
```env
MAX_CONTENT_LENGTH=26214400
PRIVATE_STORAGE_PATH=instance/encrypted_storage
ALLOWED_FILE_EXTENSIONS=pdf,txt,docx,xlsx,csv,png,jpg,jpeg
UPLOAD_RATE_LIMIT=10 per minute
```
1. Ensure `KEK_BASE64` and `KEK_VERSION=1` are set in `.env` (via `scripts/generate_kek.py`).
2. Start the server (`python run.py`), sign in, and upload a test PDF at `/files/upload`.
3. Confirm a new `.enc` file appears in `instance/encrypted_storage/` with ciphertext (no `%PDF-` header) and matching `files` + `file_keys` rows exist in MySQL.

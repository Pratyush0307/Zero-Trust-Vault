# Development Log

## Phase 1 — Environment Setup and Project Initialization

### Environment Details
- **OS:** Windows 11
- **Workspace:** `d:\Study\4th year\CAAM\Project` (initially empty)
- **Python:** `3.11.8`
- **Git:** `2.56.1.windows.1` (repository not yet initialized via `git init`)
- **MySQL Server:** `MySQL2610` (`Ver 26.10.0 for Win64 on x86_64`), running on `127.0.0.1:3306`

### Dependencies Installed (`venv`)
- `Flask==3.1.3`, `Flask-SQLAlchemy==3.1.1`, `Flask-Login==0.6.3`, `Flask-WTF==1.3.0`, `Flask-Limiter==4.1.1`, `Flask-Migrate==4.1.0`, `PyMySQL==1.2.4`, `cryptography==46.0.7`, `argon2-cffi==25.1.0`, `python-dotenv==1.2.4`, `email-validator==2.4.0`

### Phase 1 Summary
- Created modular Flask folder structure, `.gitignore`, `.env.example`, `app/__init__.py`, `app/config.py`, `app/extensions.py`, `app/routes/main.py`, `run.py`, Bootstrap 5 templates, and `tests/test_phase1.py` (`4/4` tests passing).

---

## Phase 2 — Database Schema Design and SQLAlchemy Models

### Pre-Check & Environment Resolution
- Reset MySQL `root@localhost` password via official `--init-file` procedure and confirmed `MySQL2610` running.
- Created `secure_file_sharing` database (`utf8mb4_unicode_ci`) and `sfs_app_user@localhost`; verified `SELECT 1` -> `1` and `SELECT DATABASE()` -> `secure_file_sharing` via Flask-SQLAlchemy.

### Models Created (`app/models/`)
- `_base.py`: `PKType` (`BigInteger` in MySQL 8 with `Integer` SQLite variant for tests) and `utc_now()`.
- `user.py` (`users`), `file.py` (`files`), `file_permission.py` (`file_permissions`), `file_key.py` (`file_keys`), `audit_log.py` (`audit_logs`), `external_share_link.py` (`external_share_links`), `login_attempt.py` (`login_attempts`), `security_event.py` (`security_events`), and `__init__.py`.

### Migration Details
- Initialized Alembic via `flask --app run db init`.
- Generated `migrations/versions/0af4858340c8_initial_database_schema.py` via `flask --app run db migrate -m "Initial database schema"`.
- Applied migration via `flask --app run db upgrade`.
- Verified tables in MySQL: `alembic_version`, `audit_logs`, `external_share_links`, `file_keys`, `file_permissions`, `files`, `login_attempts`, `security_events`, `users`.

### Constraints & Indexes Highlight
- Unique constraints on `users.username`, `users.email`, `files.file_uuid`, `files.stored_filename`, `audit_logs.current_hash`, `external_share_links.token_hash`.
- `uq_active_file_recipient_permission` on `(file_id, recipient_id, active_marker)` enforces at most one active permission per file/recipient while preserving historical revoked/expired rows.
- Composite indexes: `ix_file_perm_lookup`, `ix_file_keys_file_status`, `ix_audit_resource`, `ix_login_attempts_email_ip_time`.
- Non-destructive foreign keys (`ON DELETE SET NULL` for `audit_logs` & `security_events`; `ON DELETE RESTRICT` for `files`, `file_keys`, `file_permissions`, `external_share_links`).

### Database Tests
- Created `tests/test_phase2_models.py` (6 tests) and ran `.\venv\Scripts\python.exe -m unittest discover -s tests -v`: **10 tests passed in 0.278s**.

---

## Phase 3 — User Authentication, Session Management & RBAC

### Files Created / Updated
- `app/security/password.py`, `app/security/session.py`, `app/security/decorators.py`, `app/security/__init__.py`
- `app/audit/service.py` (Phase 3 auth audit & security event helper)
- `app/auth/forms.py`, `app/auth/services.py`, `app/auth/routes.py`
- `app/admin/routes.py`
- `app/models/user.py` (`UserMixin`, `is_active` from `account_status`, `is_admin`)
- `app/config.py`, `app/extensions.py`, `app/__init__.py`, `.env.example`
- `app/templates/base.html`, `app/templates/auth/register.html`, `app/templates/auth/login.html`, `app/templates/dashboard/user_dashboard.html`, `app/templates/admin/dashboard.html`, `app/templates/errors/403.html`, `app/templates/errors/404.html`, `app/templates/errors/429.html`, `app/static/js/auth.js`
- `tests/test_phase3_auth.py`, `docs/AUTHENTICATION_AND_RBAC.md`

### Errors Encountered and Fixes
1. **CSRF Session Token Missing After `session.clear()` in Test Suite:** In `tests/test_phase3_auth.py`, keeping an outer `app.app_context()` pushed across multiple `test_client()` requests caused `Flask-WTF` `g.csrf_token` to persist across `session.clear()` on login, so `GET /dashboard` skipped writing `session['csrf_token']`. Fixed by scoping `with self.app.app_context():` only around DB setup/assertions so each `test_client()` request uses a fresh `g` just like real HTTP requests.

### Test Results
- `.\venv\Scripts\python.exe -m unittest discover -s tests -v`: **20 tests passed in 0.597s** (Phase 1: 4, Phase 2: 6, Phase 3: 10).

---

## Phase 4 — Cryptographic Engine (AES-256-GCM, Envelope Encryption & SHA-256)

### Files Created / Updated
- `app/security/crypto/`: `__init__.py`, `constants.py`, `exceptions.py`, `aad.py`, `integrity.py`, `encryption.py`, `key_wrapping.py`, `key_manager.py`
- `scripts/generate_kek.py` (dev-only Base64 256-bit KEK generator)
- `app/models/file.py` (`encryption_version`), `app/models/file_key.py` (`wrapping_nonce`, `key_version`)
- `migrations/versions/6443aac17f62_add_wrapping_nonce_key_version_and_.py`
- `tests/test_phase4_crypto.py`, `tests/test_phase2_models.py` (added required `wrapping_nonce` to `FileKey` fixture)
- `docs/CRYPTOGRAPHIC_ARCHITECTURE.md`, `.env.example`, `README.md`

### Migration & Schema Decisions
- Added `file_keys.wrapping_nonce` (`LargeBinary(12)`), `file_keys.key_version` (`Integer`), and `files.encryption_version` (`Integer`) in reversible migration `6443aac17f62` so DEK wrapping nonces and cipher/key versions are explicitly stored and auditable.

### Test Results
- `.\venv\Scripts\python.exe -m unittest discover -s tests -v`: **27 tests passed in 1.142s** (Phase 1: 4, Phase 2: 6, Phase 3: 10, Phase 4: 7).

---

## Phase 5 — Secure File Upload and Encrypted File Storage

### Files Created / Updated
- `app/storage/`: `__init__.py`, `validators.py`, `storage_manager.py`, `file_service.py`
- `app/uploads/`: `__init__.py`, `routes.py`
- `app/config.py`, `app/__init__.py`, `.env.example`
- `app/templates/files/`: `upload.html`, `list.html`, `details.html`
- `app/templates/errors/413.html`, `app/templates/base.html`, `app/templates/dashboard/user_dashboard.html`
- `tests/test_phase5_upload.py`, `docs/SECURE_FILE_STORAGE.md`, `README.md`

### Errors Encountered and Fixes
1. **Mocking `db.session.commit` in Failure Cleanup Test:** Patching `db.session.commit` globally in `test_db_failure_cleans_up_encrypted_files` caused `FILE_UPLOAD_INITIATED` audit logging to raise before reaching file persistence. Fixed by patching `app.storage.file_service.db.session.flush` so the failure occurs inside the upload transaction's `try...except` block and exercises rollback + `cleanup_file()`.

### Test Results
- `.\venv\Scripts\python.exe -m unittest discover -s tests -v`: **32 tests passed in 1.089s** (Phase 1: 4, Phase 2: 6, Phase 3: 10, Phase 4: 7, Phase 5: 5).

---

## Phase 6 — Internal File Sharing & Permission Management

### Files Created / Updated
- `app/sharing/`: `validators.py`, `permissions.py`, `services.py`, `routes.py`
- `app/__init__.py`, `app/uploads/routes.py`
- `app/templates/sharing/manage_permissions.html`, `app/templates/sharing/shared_with_me.html`, `app/static/js/sharing.js`
- `app/templates/files/list.html`, `app/templates/base.html`, `app/templates/dashboard/user_dashboard.html`
- `tests/test_phase6_sharing.py`, `docs/INTERNAL_FILE_SHARING.md`, `README.md`

### Key Design Decisions
- **History-Preserving Updates:** `update_permission()` archives the existing `ACTIVE` permission row (`REVOKED`, `active_marker=None`) and inserts a new `ACTIVE` row in one transaction, preserving complete permission history while respecting `uq_active_file_recipient_permission`.
- **UTC Normalization:** `ensure_utc()` normalizes naive SQLite test datetimes and aware MySQL datetimes consistently.
- **Strict `DOWNLOAD` Distinction:** `DOWNLOAD`-only recipients pass `check_file_permission(..., "DOWNLOAD")` but are denied `VIEW` metadata access (`/files/<uuid>/details` returns `403`, and `/sharing/my-shared-files` masks filename).

### Test Results
- `.\venv\Scripts\python.exe -m unittest discover -s tests -v`: **35 tests passed in 1.610s** (Phase 1: 4, Phase 2: 6, Phase 3: 10, Phase 4: 7, Phase 5: 5, Phase 6: 3).

---

## Phase 7 — External Secure Sharing Links

### Files Created / Updated
- `app/services/external_sharing/`: `__init__.py`, `token_service.py`, `password_service.py`, `otp_service.py`, `external_share_service.py`
- `app/external_sharing/`: `__init__.py`, `routes.py`
- `app/models/external_share_link.py`, `app/config.py`, `app/__init__.py`, `.env.example`
- `app/templates/external_sharing/`: `manage_links.html`, `overview.html`, `access.html`, `unavailable.html`
- `app/templates/files/list.html`, `app/templates/base.html`
- `tests/test_phase7_external_sharing.py`, `docs/EXTERNAL_SECURE_SHARING.md`, `README.md`

### Key Design Decisions
- **Conditional Atomic Access Counter:** `record_external_share_access()` executes a conditional `UPDATE` checking `is_revoked`, `expires_at`, and `access_count < max_access_count` in one statement to prevent concurrent requests from exceeding limits.
- **OTP Guard:** Because no email/SMTP provider is configured, `is_otp_configured()` returns `False` and `otp_required=True` is explicitly rejected rather than simulating OTP delivery.

### Test Results
- `.\venv\Scripts\python.exe -m unittest discover -s tests -v`: **38 tests passed in 2.034s** (Phase 1: 4, Phase 2: 6, Phase 3: 10, Phase 4: 7, Phase 5: 5, Phase 6: 3, Phase 7: 3).

---

## Phase 8 — Secure File Download, Decryption & Integrity Verification

### Files Created / Updated
- `app/services/download/`: `__init__.py`, `exceptions.py`, `authorization_service.py`, `download_service.py`
- `app/uploads/routes.py` (`GET /files/<file_id>/download`), `app/external_sharing/routes.py` (`GET /external-share/<token>/download`), `app/services/external_sharing/external_share_service.py`
- `app/templates/files/list.html`, `app/templates/files/details.html`, `app/templates/sharing/shared_with_me.html`, `app/templates/external_sharing/access.html`
- `tests/test_phase8_download.py`, `docs/SECURE_DOWNLOAD_AND_INTEGRITY.md`, `README.md`

### Key Design Decisions
- **Zero-Double-Count External Downloads:** `session["ext_auth"]` tracks an already-counted authorization from `/external-share/<token>` or `/verify-password` so clicking Download does not double-count `access_count`, while direct `/download` requests only increment `access_count` after decryption and SHA-256 verification succeed.
- **Fail-Closed Verification:** Plaintext is decrypted in memory only after authorization passes and is returned only after both AES-256-GCM tag verification and constant-time SHA-256 comparison succeed.

### Test Results
- `.\venv\Scripts\python.exe -m unittest discover -s tests -v`: **41 tests passed in 2.434s** (Phases 1–8).

---

## Phase 9 — Tamper-Evident Audit Logging & Security Monitoring

### Files Created / Updated
- `app/security/audit/`: `__init__.py`, `constants.py`, `exceptions.py`, `canonicalization.py`, `hashing.py`, `checkpoint_service.py`, `chain_service.py`, `verification_service.py`, `retention_service.py`
- `app/services/security_monitoring/`: `__init__.py`, `alert_service.py`, `detection_service.py`
- `app/models/audit_checkpoint.py`, `app/models/audit_log.py`, `app/models/__init__.py`
- `migrations/versions/99ee2e50ce67_add_audit_sequence_number_chain_version_.py`
- `app/audit/service.py`, `app/admin/routes.py`, `app/config.py`, `.env.example`
- `app/templates/admin/`: `dashboard.html`, `security_overview.html`, `security_audit_logs.html`, `security_events.html`, `security_integrity.html`, `security_checkpoints.html`
- `tests/test_phase9_audit_logging.py`, `tests/test_phase9_audit_integrity.py`, `tests/test_phase9_security_monitoring.py`
- `docs/TAMPER_EVIDENT_AUDIT_LOGGING.md`, `docs/SECURITY_MONITORING.md`, `README.md`

### Test Results
- `.\venv\Scripts\python.exe -m unittest discover -s tests -v`: **47 tests passed in 3.275s** (Phases 1–9).

---

## Phase 10 — Frontend Integration, Admin Dashboard & Complete UI

### Files Created / Updated
- Static assets: `app/static/css/style.css`, `app/static/js/main.js`, `app/static/js/file_upload.js`, `app/static/images/logo.svg`, `app/static/images/favicon.svg`
- Partials & Layout: `app/templates/base.html`, `app/templates/partials/` (`_navbar.html`, `_sidebar.html`, `_flashes.html`, `_footer.html`)
- Upgraded pages: `index.html`, `dashboard/user_dashboard.html`, `profile/profile.html`, `files/list.html`, `files/upload.html`, `admin/dashboard.html`, `admin/users.html`, `admin/files.html`, `errors/500.html`
- Backend routes extended for real DB metrics, search/filter/sort, profile, and admin user/file views: `app/auth/routes.py`, `app/uploads/routes.py`, `app/admin/routes.py`, `app/__init__.py`
- Tests & Docs: `tests/test_phase10_frontend.py`, `docs/FRONTEND_AND_DASHBOARD.md`, `README.md`

### Test Results
- `.\venv\Scripts\python.exe -m unittest discover -s tests -v`: **49 tests passed** (Phases 1–10).

---

## Phase 11 — Complete Integration, Security Testing & System Validation

### Security Findings & Remediations
- **P11-01 (Low — Fixed):** Hardened `_is_safe_redirect` in `app/auth/routes.py` to reject `\\` and `//` prefixes.
- **P11-02 (Low — Fixed):** Added `Content-Security-Policy` header in `app/__init__.py` and replaced inline `onclick` in `manage_links.html` with CSP-compliant `data-copy-target`.

### Tests & Reports Created
- `tests/test_phase11_integration.py`, `tests/test_phase11_web_security.py`, `tests/test_phase11_crypto_audit_perf.py`
- `docs/PHASE11_INTEGRATION_TEST_REPORT.md`, `docs/PHASE11_SECURITY_ASSESSMENT.md`, `docs/PHASE11_VULNERABILITY_FINDINGS.md`, `docs/PHASE11_CRYPTOGRAPHIC_VALIDATION.md`, `docs/PHASE11_PERFORMANCE_REPORT.md`, `docs/FINAL_SYSTEM_VALIDATION.md`

### Final Verification
- `.\venv\Scripts\python.exe -m compileall -q app tests`: exit code `0`.
- `.\venv\Scripts\python.exe -m unittest discover -s tests -v`: **54 tests passed** (Phases 1–11).

# Database Design — Zero-Trust Secure File Sharing System

## 1. Database Overview

- **Engine:** MySQL (`MySQL Community Server 26.10.0`, `utf8mb4` / `utf8mb4_unicode_ci`)
- **Database Name:** `secure_file_sharing`
- **ORM & Migrations:** `Flask-SQLAlchemy` + `Flask-Migrate` (Alembic revision `0af4858340c8`)
- **Primary Key Strategy:** `BIGINT` in MySQL 8 (mapped via `PKType` with SQLite `INTEGER` variant for isolated unit tests).
- **Timestamps:** All timestamps are stored as timezone-aware UTC (`datetime.now(timezone.utc)`).

---

## 2. Entity-Relationship Diagram

```mermaid
erDiagram
    USERS ||--o{ FILES : "owns"
    USERS ||--o{ FILE_PERMISSIONS : "grants"
    USERS ||--o{ FILE_PERMISSIONS : "receives"
    USERS ||--o{ EXTERNAL_SHARE_LINKS : "creates"
    USERS ||--o{ AUDIT_LOGS : "triggers"
    USERS ||--o{ SECURITY_EVENTS : "involved_in"
    FILES ||--o{ FILE_KEYS : "secured_by"
    FILES ||--o{ FILE_PERMISSIONS : "shared_via"
    FILES ||--o{ EXTERNAL_SHARE_LINKS : "exposed_via"

    USERS {
        bigint id PK
        varchar username UK
        varchar email UK
        varchar password_hash
        varchar full_name
        enum role
        enum account_status
        datetime created_at
        datetime updated_at
        datetime last_login
    }

    FILES {
        bigint id PK
        varchar file_uuid UK
        bigint owner_id FK
        varchar original_filename
        varchar stored_filename UK
        varchar file_extension
        varchar mime_type
        bigint file_size
        varchar storage_path
        varchar encryption_algorithm
        varbinary nonce
        varbinary authentication_tag
        varchar original_sha256
        enum encryption_status
        enum file_status
        datetime created_at
        datetime updated_at
    }

    FILE_KEYS {
        bigint id PK
        bigint file_id FK
        varbinary wrapped_dek
        varchar kek_version
        varchar key_algorithm
        datetime created_at
        datetime updated_at
        enum key_status
    }

    FILE_PERMISSIONS {
        bigint id PK
        bigint file_id FK
        bigint owner_id FK
        bigint recipient_id FK
        enum permission_type
        datetime granted_at
        datetime expires_at
        datetime revoked_at
        enum permission_status
        boolean active_marker
    }

    EXTERNAL_SHARE_LINKS {
        bigint id PK
        bigint file_id FK
        bigint created_by FK
        varchar token_hash UK
        enum permission_type
        datetime expires_at
        int max_access_count
        int access_count
        varchar password_hash
        boolean is_revoked
        datetime created_at
        datetime last_accessed_at
    }

    AUDIT_LOGS {
        bigint id PK
        bigint user_id FK
        varchar action
        varchar resource_type
        varchar resource_id
        varchar ip_address
        varchar user_agent
        text event_details
        varchar previous_hash
        varchar current_hash UK
        datetime created_at
    }

    LOGIN_ATTEMPTS {
        bigint id PK
        varchar email
        varchar ip_address
        boolean success
        datetime attempted_at
        varchar user_agent
    }

    SECURITY_EVENTS {
        bigint id PK
        bigint user_id FK
        varchar event_type
        enum severity
        text description
        varchar source_ip
        varchar resource_type
        varchar resource_id
        datetime created_at
        datetime resolved_at
        enum event_status
    }
```

---

## 3. Table Specifications

### `users`
- **Purpose:** Registered user accounts, Argon2id password hashes, and RBAC roles.
- **Columns:** `id` (PK), `username` (`VARCHAR(64)`, UK, IDX), `email` (`VARCHAR(255)`, UK, IDX), `password_hash` (`VARCHAR(255)`), `full_name` (`VARCHAR(120)`), `role` (`ENUM('USER','ADMIN')`, IDX), `account_status` (`ENUM('ACTIVE','SUSPENDED','DISABLED')`, IDX), `created_at`, `updated_at`, `last_login`.

### `files`
- **Purpose:** Encrypted file metadata and storage location (never plaintext file contents).
- **Columns:** `id` (PK), `file_uuid` (`VARCHAR(36)`, UK, IDX), `owner_id` (FK -> `users.id`, `ON DELETE RESTRICT`), `original_filename`, `stored_filename` (`VARCHAR(128)`, UK), `file_extension`, `mime_type`, `file_size` (`BIGINT`), `storage_path`, `encryption_algorithm` (`AES-256-GCM`), `nonce` (`VARBINARY(12)`), `authentication_tag` (`VARBINARY(16)`), `original_sha256` (`VARCHAR(64)`, IDX), `encryption_status` (`PENDING|ENCRYPTED|FAILED`), `file_status` (`ACTIVE|DELETED|QUARANTINED`), `created_at`, `updated_at`.
- **AES-GCM Ciphertext & Tag Representation:** Ciphertext bytes are written to `storage/<stored_filename>` outside `app/static/`. The 96-bit (12-byte) `nonce` and 128-bit (16-byte) `authentication_tag` are stored separately as `VARBINARY` columns in `files` for explicit metadata verification before/during decryption.

### `file_keys`
- **Purpose:** Stores wrapped Data Encryption Keys (DEKs) with KEK version tracking for future rotation.
- **Columns:** `id` (PK), `file_id` (FK -> `files.id`, `ON DELETE RESTRICT`), `wrapped_dek` (`VARBINARY(128)`), `kek_version` (`VARCHAR(32)`, IDX), `key_algorithm` (`AES-256-GCM-KEYWRAP`), `created_at`, `updated_at`, `key_status` (`ACTIVE|ROTATED|REVOKED`, IDX).
- **Indexes:** `ix_file_keys_file_status` on `(file_id, key_status)`.

### `file_permissions`
- **Purpose:** Internal user-to-user sharing permissions with expiry, immediate revocation, and historical retention.
- **Columns:** `id` (PK), `file_id` (FK -> `files.id`), `owner_id` (FK -> `users.id`), `recipient_id` (FK -> `users.id`), `permission_type` (`VIEW|DOWNLOAD|VIEW_DOWNLOAD`), `granted_at`, `expires_at` (IDX), `revoked_at`, `permission_status` (`ACTIVE|REVOKED|EXPIRED`, IDX), `active_marker` (`BOOLEAN`, nullable).
- **Constraints & Indexes:** `uq_active_file_recipient_permission` on `(file_id, recipient_id, active_marker)` prevents duplicate active permissions while allowing unlimited historical `REVOKED`/`EXPIRED` rows (where `active_marker` is `NULL`). `ix_file_perm_lookup` on `(file_id, recipient_id, permission_status)`.

### `external_share_links`
- **Purpose:** Token-based external sharing links storing only SHA-256 token hashes.
- **Columns:** `id` (PK), `file_id` (FK -> `files.id`), `created_by` (FK -> `users.id`), `token_hash` (`VARCHAR(64)`, UK, IDX), `permission_type` (`VIEW|DOWNLOAD|VIEW_DOWNLOAD`), `expires_at` (IDX), `max_access_count`, `access_count`, `password_hash` (nullable), `is_revoked` (IDX), `created_at`, `last_accessed_at`.

### `audit_logs`
- **Purpose:** Append-only, hash-chained audit trail supporting authenticated and unauthenticated actors.
- **Columns:** `id` (PK), `user_id` (FK -> `users.id`, `ON DELETE SET NULL`, nullable), `action` (IDX), `resource_type` (IDX), `resource_id` (IDX), `ip_address`, `user_agent`, `event_details` (`TEXT` canonical JSON), `previous_hash` (`VARCHAR(64)`), `current_hash` (`VARCHAR(64)`, UK, IDX), `created_at` (IDX).
- **Indexes:** `ix_audit_resource` on `(resource_type, resource_id)`.

### `login_attempts`
- **Purpose:** Persistent brute-force and authentication attempt history.
- **Columns:** `id` (PK), `email` (IDX), `ip_address` (IDX), `success` (IDX), `attempted_at` (IDX), `user_agent`.
- **Indexes:** `ix_login_attempts_email_ip_time` on `(email, ip_address, attempted_at)`.

### `security_events`
- **Purpose:** High-severity security alerts for administrative monitoring.
- **Columns:** `id` (PK), `user_id` (FK -> `users.id`, `ON DELETE SET NULL`, nullable), `event_type` (IDX), `severity` (`LOW|MEDIUM|HIGH|CRITICAL`, IDX), `description`, `source_ip` (IDX), `resource_type`, `resource_id`, `created_at` (IDX), `resolved_at`, `event_status` (`OPEN|INVESTIGATING|RESOLVED|DISMISSED`, IDX).

---

## 4. Security Considerations

1. **No Plaintext Secrets:** `users.password_hash` (Argon2id), `file_keys.wrapped_dek` (KEK-wrapped), and `external_share_links.token_hash` (SHA-256) ensure no plaintext credentials, DEKs, KEKs, or share tokens are stored in MySQL.
2. **Non-Destructive Cascades:** `audit_logs` and `security_events` use `ON DELETE SET NULL`; `files`, `file_keys`, `file_permissions`, and `external_share_links` use `ON DELETE RESTRICT` to prevent accidental loss of audit history or key material.
3. **KEK Isolation:** The Key Encryption Key (KEK) is never stored in MySQL and is supplied only via environment configuration.

---

## 5. Migration Instructions

```powershell
# Generate a new migration after model changes
.\venv\Scripts\python.exe -m flask --app run db migrate -m "Describe change"

# Apply pending migrations to MySQL
.\venv\Scripts\python.exe -m flask --app run db upgrade

# Check current migration revision
.\venv\Scripts\python.exe -m flask --app run db current
```

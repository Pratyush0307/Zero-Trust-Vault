# Internal File Sharing & Permission Management

## 1. Architecture Overview
Internal sharing enables file owners to grant time-bounded, revocable permissions (`VIEW`, `DOWNLOAD`, `VIEW_DOWNLOAD`) to other active registered users via the `file_permissions` table. Every protected operation passes through the centralized Zero-Trust verifier in `app/sharing/permissions.py`.

## 2. Authorization Decision Flow

```mermaid
flowchart TD
    Req["Protected File Request"] --> Auth["1. Authenticated & Active User?"]
    Auth -->|No| Deny["Deny (401/302 or 403)"]
    Auth -->|Yes| Exists["2. File Exists & ACTIVE?"]
    Exists -->|No| NotFound["404 Not Found"]
    Exists -->|Yes| Owner{"3. Is File Owner?"}
    Owner -->|Yes| Allow["Allow"]
    Owner -->|No| Manage{"4. Action == MANAGE?"}
    Manage -->|Yes| Deny403["Deny (403) + Audit/SecurityEvent"]
    Manage -->|No| Perm["5. Active FilePermission Exists?"]
    Perm -->|No| Deny403
    Perm -->|Yes| RevExp{"6. Not Revoked & Not Expired (UTC)?"}
    RevExp -->|No| Deny403
    RevExp -->|Yes| Match{"7. Permission Covers Action?"}
    Match -->|No| Deny403
    Match -->|Yes| Allow
```

## 3. Permission Matrix

| User Role / Type | View Metadata | Download Auth (Phase 8) | Manage Permissions |
| :--- | :---: | :---: | :---: |
| **File Owner** | Yes | Yes | Yes |
| **`VIEW` Recipient** | Yes | No | No |
| **`DOWNLOAD` Recipient** | No | Yes | No |
| **`VIEW_DOWNLOAD` Recipient** | Yes | Yes | No |
| **Unshared / Anonymous** | No | No | No |

## 4. Permission Lifecycle & History Preservation
- **Assignment (`share_file`):** Prevents self-sharing, validates recipient active status, validates future UTC expiration, and relies on `uq_active_file_recipient_permission` (`file_id`, `recipient_id`, `active_marker`) to prevent duplicate active shares.
- **Updates (`update_permission`):** Locks the active row (`with_for_update()`), marks the previous permission `REVOKED` (`active_marker = None`), and inserts a new `ACTIVE` row, preserving full permission history.
- **Revocation (`revoke_permission`):** Immediately sets `permission_status = "REVOKED"`, `revoked_at = utc_now()`, and `active_marker = None` without deleting rows.
- **Expiration:** Checked at runtime (`ensure_utc(expires_at) <= utc_now()`) on every authorization check even before `expire_stale_permissions()` updates database status.

## 5. Recipient Lookup (`GET /sharing/users/search?q=<query>`)
- Requires authentication and `30 per minute` rate limit.
- Requires at least 2 characters, uses parameterized `ilike` queries against active users, excludes the caller, limits to 10 results, and returns only `{id, username, full_name}`.

## 6. Security Limitations
- SQLite used in `TestingConfig` does not enforce row-level `SELECT ... FOR UPDATE` locking; full row-level concurrency locking applies on MySQL 8 InnoDB in development/production.
- Download execution itself is deferred to Phase 8; Phase 6 enforces `DOWNLOAD` authorization via `check_file_permission()`.

## 7. Manual Testing Instructions
1. Start the server (`python run.py`) and register two accounts (`Alice` and `Bob`).
2. As `Alice`, upload a file at `/files/upload`, open **My Files** → **Share**, search for `bob`, and grant `VIEW`.
3. As `Bob`, open **Shared With Me** (`/sharing/my-shared-files`) and **Details**; verify metadata is visible.
4. As `Alice`, update `Bob` to `DOWNLOAD`, then `VIEW_DOWNLOAD`, and finally click **Revoke**. Verify `Bob` immediately loses access and all historical rows remain in `file_permissions`.

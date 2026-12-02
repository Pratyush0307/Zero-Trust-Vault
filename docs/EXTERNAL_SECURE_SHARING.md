# External Secure Sharing Links

## 1. Architecture Overview
External sharing allows authenticated file owners to generate temporary, revocable, token-based links for external recipients without accounts. Only the **SHA-256 hash** of the 256-bit `secrets.token_urlsafe(32)` token is stored in `external_share_links`; the raw token is displayed once upon creation and never persisted or logged.

## 2. Token Generation, Hashing & Validation
- **Generation:** `secrets.token_urlsafe(32)` (256 bits of CSPRNG entropy).
- **Hashing:** `hashlib.sha256(token.encode("utf-8")).hexdigest()` stored in `external_share_links.token_hash`.
- **Validation (`validate_external_share_link`):**
  1. Validates URL-safe token format and length (`32..128`).
  2. Hashes token and queries `token_hash`.
  3. Verifies hash in constant time (`hmac.compare_digest`).
  4. Checks `is_revoked == False`, `expires_at > utc_now()`, `access_count < max_access_count` (if set), and `file.file_status == "ACTIVE"`.
  5. Returns a generic `404` unavailable page on any failure to resist token enumeration.

## 3. Optional Password Protection & OTP Status
- **Password Protection:** Optional Argon2id password hash (`external_share_links.password_hash`). Never stored in plaintext, never placed in URLs, and never increments `access_count` on failed attempts. Protected by `EXTERNAL_SHARE_RATE_LIMIT` (`10 per minute`).
- **OTP Verification:** `is_otp_configured()` returns `False` because no SMTP/email delivery provider is configured in this project. Attempts to create an `otp_required=True` link are rejected, and `/external-share/<token>/verify-otp` returns `501` until an email provider is integrated.

## 4. Access Limits & Concurrency
- `record_external_share_access()` performs an atomic conditional `UPDATE` (`access_count = access_count + 1` only while `is_revoked = False`, `expires_at > now`, and `access_count < max_access_count`).
- Only successful authorizations increment `access_count`.
- `authorize_external_access()` returns `{"authorized": True, "share_link_id": ..., "file_id": ..., "permissions": [...]}` for Phase 8 download consumption.

## 5. Routes
- **Owner Routes (`@login_required`):**
  - `GET /external-sharing`
  - `GET /external-sharing/files/<file_id>/links`
  - `POST /external-sharing/files/<file_id>/create`
  - `POST /external-sharing/links/<link_id>/revoke`
- **Public Recipient Routes:**
  - `GET /external-share/<token>`
  - `POST /external-share/<token>/verify-password`
  - `POST /external-share/<token>/verify-otp`

## 6. Environment Configuration
```env
EXTERNAL_SHARE_MAX_LIFETIME_HOURS=168
EXTERNAL_SHARE_DEFAULT_LIFETIME_HOURS=24
EXTERNAL_SHARE_MAX_ACCESS_COUNT=100
EXTERNAL_SHARE_RATE_LIMIT=10 per minute
EXTERNAL_SHARE_PASSWORD_MAX_ATTEMPTS=5
EXTERNAL_SHARE_OTP_ENABLED=false
EXTERNAL_SHARE_OTP_EXPIRY_MINUTES=5
EXTERNAL_SHARE_OTP_MAX_ATTEMPTS=5
```

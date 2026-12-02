# Authentication, Session Management & RBAC

## 1. Authentication Architecture
Authentication and authorization are separated across modular components:
- **`app/security/password.py`**: Argon2id password hashing, verification, and rehash detection (`argon2-cffi`).
- **`app/security/session.py`**: `Flask-Login` configuration (`session_protection = "strong"`), DB-backed `load_user()`, fixation-safe `establish_user_session()`, and `clear_user_session()`.
- **`app/security/decorators.py`**: Reusable `login_required`, `role_required(*roles)`, and `admin_required` decorators.
- **`app/auth/`**: `RegisterForm`, `LoginForm`, `register_user()`, `authenticate_user()`, and Blueprint routes (`/register`, `/login`, `/logout`, `/dashboard`).
- **`app/admin/`**: RBAC-protected `/admin/dashboard`.

## 2. Argon2id Password Hashing
- Uses `argon2.PasswordHasher(type=Type.ID)` with configurable parameters:
  - `PASSWORD_HASH_TIME_COST` (default `3`)
  - `PASSWORD_HASH_MEMORY_COST` (default `65536` KiB / 64 MiB)
  - `PASSWORD_HASH_PARALLELISM` (default `2`)
  - 16-byte random salt per password and 32-byte hash length.
- `verify_password()` safely catches `VerifyMismatchError`, `VerificationError`, and `InvalidHashError`.
- `needs_rehash()` detects outdated hash parameters and upgrades the stored hash on next successful login.

## 3. Registration & Login Workflows
- **Registration (`GET/POST /register`):** Validates username (`3-64` chars, `[A-Za-z0-9_-]+`), email, full name, and strong password (`>= 10` chars with uppercase, lowercase, digit, symbol). Public registration always assigns `role = "USER"` and `account_status = "ACTIVE"`, ignoring any client-supplied role fields.
- **Login (`GET/POST /login`):** Accepts username or email, checks lockout threshold, verifies Argon2id hash, enforces `account_status == "ACTIVE"`, returns generic error messages to prevent username enumeration, updates `last_login`, and establishes a cleared, permanent session.
- **Logout (`POST /logout`):** CSRF-protected POST endpoint calling `logout_user()` and `session.clear()`.

## 4. Session Management & Security Settings
- `SESSION_COOKIE_HTTPONLY = True`
- `SESSION_COOKIE_SAMESITE = "Lax"`
- `SESSION_COOKIE_SECURE`: Configurable via env (`false` for local HTTP dev, `true` in production HTTPS).
- `PERMANENT_SESSION_LIFETIME = 30 minutes`
- `login_manager.session_protection = "strong"`

## 5. Role-Based Access Control (RBAC)
- Roles: `USER` and `ADMIN` (always read from the database-backed `current_user`, never from request parameters).
- Unauthenticated requests are redirected to `/login`.
- Authenticated users lacking required roles receive HTTP `403` and generate `UNAUTHORIZED_ACCESS_ATTEMPT` (`audit_logs`) and `RBAC_ACCESS_DENIED` (`security_events`).

## 6. Login Attempt Tracking, Lockout, CSRF & Rate Limiting
- Every login attempt (success or failure) is recorded in `login_attempts` without passwords.
- Temporary lockout activates after `MAX_FAILED_LOGIN_ATTEMPTS` (default `5`) within `LOGIN_LOCKOUT_MINUTES` (default `15`), logging `ACCOUNT_LOCKOUT` and a `HIGH` `LOGIN_LOCKOUT_TRIGGERED` security event.
- `Flask-WTF` `CSRFProtect` is enabled globally (including in `TestingConfig`).
- `Flask-Limiter` enforces `LOGIN_RATE_LIMIT` (`5 per minute`) and `REGISTER_RATE_LIMIT` (`3 per hour`) on `POST` submissions. (In multi-worker production, configure `RATELIMIT_STORAGE_URI` to Redis.)

## 7. Running Authentication Tests
```powershell
.\venv\Scripts\python.exe -m unittest tests.test_phase3_auth -v
```

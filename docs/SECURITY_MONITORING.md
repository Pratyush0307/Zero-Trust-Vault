# Security Monitoring & Admin Dashboard

## 1. Pattern Detection Rules (`app/services/security_monitoring/`)
- **Authentication Monitoring (`evaluate_login_failure_pattern`):** Detects >= 5 failed `LoginAttempt` records from the same IP within 15 minutes and raises a `HIGH` `REPEATED_FAILED_LOGINS_FROM_IP` alert.
- **Access & Token Monitoring (`evaluate_unauthorized_access_pattern`):** Detects >= 3 `UNAUTHORIZED_ACCESS_ATTEMPT`, `FILE_DOWNLOAD_DENIED`, or `EXTERNAL_SHARE_ACCESS_DENIED` events within 15 minutes and raises a `HIGH` `REPEATED_UNAUTHORIZED_ACCESS` alert.
- **Cryptographic & Audit Alerts:** AES-GCM tag failures, SHA-256 mismatches, and audit chain verification failures raise `CRITICAL` `SecurityEvent` alerts.

## 2. Severity Classification
- `LOW`: Informational security events (e.g., single external link password failure).
- `MEDIUM`: Suspicious activity (e.g., single IDOR / RBAC denial).
- `HIGH`: Repeated unauthorized activity, lockouts, or missing keys/files.
- `CRITICAL`: Cryptographic integrity compromise or audit chain tampering.

## 3. Admin Security Monitoring Routes (`@admin_required`)
- `GET /admin/security` — Aggregate security metrics overview.
- `GET /admin/security/audit-logs` — Paginated, filterable Audit Log Explorer.
- `GET /admin/security/events` — Security Events list.
- `POST /admin/security/events/<id>/review` — Review event (`INVESTIGATING`, `RESOLVED`, `DISMISSED`) without modifying historical `AuditLog` entries.
- `GET /admin/security/audit-integrity` & `POST /admin/security/audit-integrity/verify` — Read-only chain & checkpoint verification.
- `GET /admin/security/checkpoints` — Checkpoint history and HMAC verification status.

"""Application-level append-only enforcement for audit records."""

from app.security.audit.exceptions import AuditError


def forbid_audit_mutation() -> None:
    """Explicitly block any application-level attempt to modify or purge audit logs."""
    raise AuditError("Audit logs are append-only and cannot be modified or deleted.")

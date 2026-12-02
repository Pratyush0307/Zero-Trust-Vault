"""Custom exceptions for tamper-evident audit logging and verification."""


class AuditError(Exception):
    """Base exception for audit subsystem failures."""


class AuditChainError(AuditError):
    """Raised when appending to the audit hash chain fails."""


class AuditVerificationError(AuditError):
    """Raised when audit chain verification fails unexpectedly."""


class CheckpointError(AuditError):
    """Raised when checkpoint key loading, signing, or verification fails."""

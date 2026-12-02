"""Tamper-evident audit logging, verification, and checkpoint package."""

from app.security.audit.chain_service import append_audit_event
from app.security.audit.checkpoint_service import (
    create_checkpoint,
    load_checkpoint_key,
    verify_checkpoint_signature,
)
from app.security.audit.constants import (
    AUDIT_EVENT_CATALOG,
    CHAIN_VERSION,
    CHECKPOINT_VERSION,
    GENESIS_HASH,
)
from app.security.audit.exceptions import (
    AuditChainError,
    AuditError,
    AuditVerificationError,
    CheckpointError,
)
from app.security.audit.verification_service import verify_audit_chain

__all__ = [
    "AUDIT_EVENT_CATALOG",
    "CHAIN_VERSION",
    "CHECKPOINT_VERSION",
    "GENESIS_HASH",
    "AuditError",
    "AuditChainError",
    "AuditVerificationError",
    "CheckpointError",
    "append_audit_event",
    "verify_audit_chain",
    "create_checkpoint",
    "load_checkpoint_key",
    "verify_checkpoint_signature",
]

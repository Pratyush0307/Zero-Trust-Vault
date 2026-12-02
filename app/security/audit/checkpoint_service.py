"""Independent HMAC-SHA-256 checkpoint signing and verification service."""

import base64
import binascii
import hashlib
import hmac
import os
from flask import current_app, has_app_context

from app.extensions import db
from app.models.audit_checkpoint import AuditCheckpoint
from app.security.audit.constants import CHECKPOINT_KEY_BYTES, CHECKPOINT_VERSION
from app.security.audit.exceptions import CheckpointError


def load_checkpoint_key(required: bool = True) -> bytes | None:
    """Load and strictly validate the 32-byte HMAC checkpoint signing key.

    Never falls back to SECRET_KEY or KEK_BASE64.
    """
    b64_val = os.getenv("AUDIT_CHECKPOINT_KEY_BASE64", "")
    if not b64_val and has_app_context():
        b64_val = current_app.config.get("AUDIT_CHECKPOINT_KEY_BASE64", "") or ""

    if not b64_val.strip():
        if required:
            raise CheckpointError("AUDIT_CHECKPOINT_KEY_BASE64 is not configured.")
        return None

    try:
        raw = base64.b64decode(b64_val.strip(), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise CheckpointError("AUDIT_CHECKPOINT_KEY_BASE64 is invalid Base64.") from exc

    if len(raw) != CHECKPOINT_KEY_BYTES:
        raise CheckpointError(
            f"Checkpoint signing key must be exactly {CHECKPOINT_KEY_BYTES} bytes."
        )
    return raw


def _checkpoint_payload(
    *, sequence_number: int, last_event_hash: str, checkpoint_version: str
) -> bytes:
    return f"{checkpoint_version}|{int(sequence_number)}|{last_event_hash}".encode("utf-8")


def create_checkpoint(*, sequence_number: int, last_event_hash: str) -> AuditCheckpoint:
    """Create and persist an HMAC-SHA-256 signed checkpoint."""
    key = load_checkpoint_key(required=True)
    payload = _checkpoint_payload(
        sequence_number=sequence_number,
        last_event_hash=last_event_hash,
        checkpoint_version=CHECKPOINT_VERSION,
    )
    signature = hmac.new(key, payload, hashlib.sha256).hexdigest()

    cp = AuditCheckpoint(
        sequence_number=sequence_number,
        last_event_hash=last_event_hash,
        checkpoint_version=CHECKPOINT_VERSION,
        signature=signature,
    )
    db.session.add(cp)
    db.session.commit()
    return cp


def verify_checkpoint_signature(checkpoint: AuditCheckpoint) -> bool:
    """Verify HMAC-SHA-256 signature of an AuditCheckpoint."""
    key = load_checkpoint_key(required=True)
    payload = _checkpoint_payload(
        sequence_number=checkpoint.sequence_number,
        last_event_hash=checkpoint.last_event_hash,
        checkpoint_version=checkpoint.checkpoint_version,
    )
    expected = hmac.new(key, payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.lower(), (checkpoint.signature or "").lower())

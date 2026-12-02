"""Serialized, transactionally consistent audit hash-chain append service."""

import threading
from typing import Any
from flask import current_app, has_app_context

from app.extensions import db
from app.models._base import utc_now
from app.models.audit_log import AuditLog
from app.security.audit.canonicalization import canonicalize_details, canonicalize_event
from app.security.audit.checkpoint_service import create_checkpoint, load_checkpoint_key
from app.security.audit.constants import CHAIN_VERSION, GENESIS_HASH
from app.security.audit.exceptions import AuditChainError, CheckpointError
from app.security.audit.hashing import compute_event_hash

_CHAIN_LOCK = threading.Lock()


def append_audit_event(
    *,
    user_id: int | None,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Append a canonical, SHA-256 hash-chained audit record atomically."""
    clean_ip = (ip_address or "")[:45] or None
    clean_ua = (user_agent or "")[:512] or None
    clean_res_id = str(resource_id)[:64] if resource_id is not None else None
    event_details_json = canonicalize_details(details)

    with _CHAIN_LOCK:
        try:
            latest = (
                AuditLog.query.filter(AuditLog.sequence_number.isnot(None))
                .order_by(AuditLog.sequence_number.desc())
                .with_for_update()
                .first()
            )
            next_seq = (latest.sequence_number + 1) if latest else 1
            prev_hash = latest.current_hash if latest else GENESIS_HASH
            created_ts = utc_now()

            canonical_payload = canonicalize_event(
                chain_version=CHAIN_VERSION,
                sequence_number=next_seq,
                action=action,
                user_id=user_id,
                resource_type=resource_type,
                resource_id=clean_res_id,
                ip_address=clean_ip,
                user_agent=clean_ua,
                event_details=event_details_json,
                created_at=created_ts,
            )
            current_hash = compute_event_hash(canonical_payload, prev_hash)

            entry = AuditLog(
                user_id=user_id,
                action=action[:64],
                resource_type=resource_type[:64],
                resource_id=clean_res_id,
                ip_address=clean_ip,
                user_agent=clean_ua,
                event_details=event_details_json,
                previous_hash=prev_hash,
                current_hash=current_hash,
                sequence_number=next_seq,
                chain_version=CHAIN_VERSION,
                created_at=created_ts,
            )
            db.session.add(entry)
            db.session.commit()
        except Exception as exc:
            db.session.rollback()
            raise AuditChainError(f"Failed to append audit record: {type(exc).__name__}") from exc

        # Optional periodic checkpoint creation when key is configured
        if has_app_context() and current_app.config.get("AUDIT_CHECKPOINT_ENABLED", False):
            interval = max(1, int(current_app.config.get("AUDIT_CHECKPOINT_INTERVAL", 100)))
            if next_seq % interval == 0:
                try:
                    if load_checkpoint_key(required=False) is not None:
                        create_checkpoint(sequence_number=next_seq, last_event_hash=current_hash)
                except CheckpointError:
                    pass

    return entry

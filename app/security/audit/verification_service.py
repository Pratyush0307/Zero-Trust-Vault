"""Read-only tamper-evident audit hash-chain and checkpoint verification service."""

from app.models.audit_checkpoint import AuditCheckpoint
from app.models.audit_log import AuditLog
from app.security.audit.canonicalization import canonicalize_event
from app.security.audit.checkpoint_service import verify_checkpoint_signature
from app.security.audit.constants import GENESIS_HASH
from app.security.audit.exceptions import CheckpointError
from app.security.audit.hashing import compute_event_hash, verify_hash_equal


def verify_audit_chain(
    *,
    start_sequence: int | None = None,
    end_sequence: int | None = None,
) -> dict:
    """Verify sequence continuity, hash linkage, canonical hashes, and checkpoints.

    Strictly read-only: never repairs, rewrites, or deletes invalid records.
    """
    query = AuditLog.query.order_by(AuditLog.id.asc())
    if start_sequence is not None:
        query = query.filter(AuditLog.sequence_number >= start_sequence)
    if end_sequence is not None:
        query = query.filter(AuditLog.sequence_number <= end_sequence)

    records = query.all()
    if not records:
        return {
            "valid": True,
            "checked_records": 0,
            "first_invalid_sequence": None,
            "reason": None,
            "checkpoint_status": "NO_RECORDS",
        }

    seen_sequences: set[int] = set()
    expected_seq = records[0].sequence_number if start_sequence is not None else 1
    prev_hash = None

    for idx, row in enumerate(records):
        seq = row.sequence_number
        if seq is None:
            return {
                "valid": False,
                "checked_records": idx + 1,
                "first_invalid_sequence": None,
                "reason": "MISSING_SEQUENCE_NUMBER",
                "checkpoint_status": "NOT_CHECKED",
            }

        if seq in seen_sequences:
            return {
                "valid": False,
                "checked_records": idx + 1,
                "first_invalid_sequence": seq,
                "reason": "DUPLICATE_SEQUENCE_NUMBER",
                "checkpoint_status": "NOT_CHECKED",
            }
        seen_sequences.add(seq)

        if seq != expected_seq:
            return {
                "valid": False,
                "checked_records": idx + 1,
                "first_invalid_sequence": seq,
                "reason": "SEQUENCE_CONTINUITY_ERROR",
                "checkpoint_status": "NOT_CHECKED",
            }

        if idx == 0 and start_sequence is None:
            if not verify_hash_equal(row.previous_hash, GENESIS_HASH):
                return {
                    "valid": False,
                    "checked_records": idx + 1,
                    "first_invalid_sequence": seq,
                    "reason": "GENESIS_HASH_MISMATCH",
                    "checkpoint_status": "NOT_CHECKED",
                }
        elif prev_hash is not None:
            if not verify_hash_equal(row.previous_hash, prev_hash):
                return {
                    "valid": False,
                    "checked_records": idx + 1,
                    "first_invalid_sequence": seq,
                    "reason": "PREVIOUS_HASH_MISMATCH",
                    "checkpoint_status": "NOT_CHECKED",
                }

        canonical = canonicalize_event(
            chain_version=row.chain_version,
            sequence_number=seq,
            action=row.action,
            user_id=row.user_id,
            resource_type=row.resource_type,
            resource_id=row.resource_id,
            ip_address=row.ip_address,
            user_agent=row.user_agent,
            event_details=row.event_details,
            created_at=row.created_at,
        )
        recomputed = compute_event_hash(canonical, row.previous_hash)
        if not verify_hash_equal(recomputed, row.current_hash):
            return {
                "valid": False,
                "checked_records": idx + 1,
                "first_invalid_sequence": seq,
                "reason": "EVENT_HASH_MISMATCH",
                "checkpoint_status": "NOT_CHECKED",
            }

        prev_hash = row.current_hash
        expected_seq += 1

    # Distinguish anchored vs unanchored valid chains
    latest_cp = AuditCheckpoint.query.order_by(
        AuditCheckpoint.sequence_number.desc(), AuditCheckpoint.id.desc()
    ).first()
    if latest_cp is None:
        cp_status = "UNANCHORED_VALID"
    else:
        try:
            sig_ok = verify_checkpoint_signature(latest_cp)
        except CheckpointError:
            cp_status = "CHECKPOINT_KEY_UNAVAILABLE"
        else:
            if not sig_ok:
                return {
                    "valid": False,
                    "checked_records": len(records),
                    "first_invalid_sequence": latest_cp.sequence_number,
                    "reason": "CHECKPOINT_SIGNATURE_INVALID",
                    "checkpoint_status": "CHECKPOINT_INVALID",
                }
            cp_row = AuditLog.query.filter_by(
                sequence_number=latest_cp.sequence_number
            ).first()
            if cp_row is None or not verify_hash_equal(
                cp_row.current_hash, latest_cp.last_event_hash
            ):
                return {
                    "valid": False,
                    "checked_records": len(records),
                    "first_invalid_sequence": latest_cp.sequence_number,
                    "reason": "CHECKPOINT_HASH_MISMATCH",
                    "checkpoint_status": "CHECKPOINT_HASH_MISMATCH",
                }
            cp_status = "ANCHORED_VALID"

    return {
        "valid": True,
        "checked_records": len(records),
        "first_invalid_sequence": None,
        "reason": None,
        "checkpoint_status": cp_status,
    }

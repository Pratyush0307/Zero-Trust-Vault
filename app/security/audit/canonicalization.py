"""Deterministic canonical serialization and log sanitization."""

from datetime import datetime, timezone
import json
from typing import Any

from app.security.audit.constants import CHAIN_VERSION
from app.security.audit.exceptions import AuditChainError

_SENSITIVE_KEYS = {
    "password",
    "password_hash",
    "token",
    "token_hash",
    "dek",
    "kek",
    "secret",
    "secret_key",
    "otp",
    "otp_hash",
    "cookie",
    "session",
    "authorization",
    "plaintext",
    "signing_key",
    "checkpoint_key",
}


def sanitize_metadata(value: Any) -> Any:
    """Recursively redact sensitive keys and validate JSON-serializable types."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if key_str.lower() in _SENSITIVE_KEYS:
                cleaned[key_str] = "[REDACTED]"
            else:
                cleaned[key_str] = sanitize_metadata(v)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [sanitize_metadata(item) for item in value]
    raise AuditChainError(f"Unsupported metadata type in audit details: {type(value).__name__}")


def normalize_utc_iso(dt: datetime) -> str:
    """Normalize a datetime to canonical UTC ISO-8601 string."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat(timespec="microseconds")


def canonicalize_details(details: dict[str, Any] | None) -> str:
    """Serialize sanitized event details into deterministic JSON."""
    sanitized = sanitize_metadata(details or {})
    return json.dumps(sanitized, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonicalize_event(
    *,
    chain_version: str = CHAIN_VERSION,
    sequence_number: int,
    action: str,
    user_id: int | None,
    resource_type: str,
    resource_id: str | None,
    ip_address: str | None,
    user_agent: str | None,
    event_details: str,
    created_at: datetime,
) -> str:
    """Build deterministic canonical JSON for an audit log record."""
    payload = {
        "chain_version": str(chain_version),
        "sequence_number": int(sequence_number),
        "action": str(action),
        "user_id": int(user_id) if user_id is not None else None,
        "resource_type": str(resource_type),
        "resource_id": str(resource_id) if resource_id is not None else None,
        "ip_address": str(ip_address) if ip_address is not None else None,
        "user_agent": str(user_agent) if user_agent is not None else None,
        "event_details": str(event_details),
        "created_at_utc": normalize_utc_iso(created_at),
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

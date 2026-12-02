"""Validation helpers for internal file sharing and expiration timestamps."""

from datetime import datetime, timezone

VALID_PERMISSION_TYPES = {"VIEW", "DOWNLOAD", "VIEW_DOWNLOAD"}


def ensure_utc(dt: datetime) -> datetime:
    """Normalize a naive or aware datetime to timezone-aware UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def validate_permission_type(permission_type: str | None) -> str:
    """Validate and normalize a permission type string."""
    cleaned = (permission_type or "").strip().upper()
    if cleaned not in VALID_PERMISSION_TYPES:
        raise ValueError("Invalid permission type. Choose VIEW, DOWNLOAD, or VIEW_DOWNLOAD.")
    return cleaned


def parse_optional_expiration(raw_value: str | datetime | None) -> datetime | None:
    """Parse an optional ISO/HTML datetime-local string and ensure it is in the future (UTC)."""
    if raw_value is None:
        return None
    if isinstance(raw_value, str):
        stripped = raw_value.strip()
        if not stripped:
            return None
        try:
            parsed = datetime.fromisoformat(stripped.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("Invalid expiration date format.") from exc
    elif isinstance(raw_value, datetime):
        parsed = raw_value
    else:
        raise ValueError("Invalid expiration value.")

    utc_dt = ensure_utc(parsed)
    if utc_dt <= datetime.now(timezone.utc):
        raise ValueError("Expiration timestamp must be in the future.")
    return utc_dt

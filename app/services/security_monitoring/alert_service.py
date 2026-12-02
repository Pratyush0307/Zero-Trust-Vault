"""Security alert creation and admin review service."""

from app.extensions import db
from app.models._base import utc_now
from app.models.security_event import SecurityEvent
from app.security.audit.chain_service import append_audit_event

VALID_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
VALID_REVIEW_STATUSES = {"INVESTIGATING", "RESOLVED", "DISMISSED"}


def create_security_alert(
    *,
    user_id: int | None,
    event_type: str,
    severity: str,
    description: str,
    source_ip: str | None,
    resource_type: str | None = None,
    resource_id: str | None = None,
) -> SecurityEvent:
    """Create and persist a SecurityEvent alert."""
    sev = severity.upper() if severity and severity.upper() in VALID_SEVERITIES else "MEDIUM"
    event = SecurityEvent(
        user_id=user_id,
        event_type=event_type[:64],
        severity=sev,
        description=description,
        source_ip=(source_ip or "")[:45] or None,
        resource_type=(resource_type or "")[:64] or None,
        resource_id=(str(resource_id)[:64] if resource_id is not None else None),
        event_status="OPEN",
    )
    db.session.add(event)
    db.session.commit()
    return event


def review_security_event(
    *,
    event_id: int,
    admin_id: int,
    new_status: str,
    ip_address: str | None,
    user_agent: str | None,
) -> SecurityEvent | None:
    """Update review status on a SecurityEvent without altering historical AuditLogs."""
    status = (new_status or "").strip().upper()
    if status not in VALID_REVIEW_STATUSES:
        raise ValueError("Invalid review status.")

    event = db.session.get(SecurityEvent, event_id)
    if event is None:
        return None

    event.event_status = status
    if status in {"RESOLVED", "DISMISSED"}:
        event.resolved_at = utc_now()
    db.session.commit()

    append_audit_event(
        user_id=admin_id,
        action="ADMIN_SECURITY_EVENT_REVIEWED",
        resource_type="SECURITY_EVENT",
        resource_id=str(event.id),
        ip_address=ip_address,
        user_agent=user_agent,
        details={"event_type": event.event_type, "new_status": status},
    )
    return event

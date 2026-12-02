"""Pattern-based security monitoring rules for suspicious activity detection."""

from datetime import timedelta
from app.models._base import utc_now
from app.models.audit_log import AuditLog
from app.models.login_attempt import LoginAttempt
from app.models.security_event import SecurityEvent
from app.services.security_monitoring.alert_service import create_security_alert


def evaluate_login_failure_pattern(
    *, ip_address: str | None, window_minutes: int = 15, threshold: int = 5
) -> SecurityEvent | None:
    """Detect repeated failed logins from a single IP address."""
    if not ip_address:
        return None
    since = utc_now() - timedelta(minutes=window_minutes)
    failures = LoginAttempt.query.filter(
        LoginAttempt.ip_address == ip_address,
        LoginAttempt.success.is_(False),
        LoginAttempt.attempted_at >= since,
    ).count()
    if failures < threshold:
        return None

    existing = SecurityEvent.query.filter(
        SecurityEvent.event_type == "REPEATED_FAILED_LOGINS_FROM_IP",
        SecurityEvent.source_ip == ip_address,
        SecurityEvent.event_status == "OPEN",
        SecurityEvent.created_at >= since,
    ).first()
    if existing is not None:
        return None

    return create_security_alert(
        user_id=None,
        event_type="REPEATED_FAILED_LOGINS_FROM_IP",
        severity="HIGH",
        description=f"Detected {failures} failed login attempts from IP within {window_minutes} minutes.",
        source_ip=ip_address,
        resource_type="AUTH",
        resource_id=ip_address,
    )


def evaluate_unauthorized_access_pattern(
    *,
    user_id: int | None,
    ip_address: str | None,
    window_minutes: int = 15,
    threshold: int = 3,
) -> SecurityEvent | None:
    """Detect repeated unauthorized access, download, or external token failures."""
    if not ip_address and not user_id:
        return None
    since = utc_now() - timedelta(minutes=window_minutes)
    denied_actions = {
        "UNAUTHORIZED_ACCESS_ATTEMPT",
        "FILE_DOWNLOAD_DENIED",
        "EXTERNAL_SHARE_ACCESS_DENIED",
    }

    query = AuditLog.query.filter(
        AuditLog.action.in_(denied_actions),
        AuditLog.created_at >= since,
    )
    if ip_address:
        query = query.filter(AuditLog.ip_address == ip_address)
    elif user_id is not None:
        query = query.filter(AuditLog.user_id == user_id)

    count = query.count()
    if count < threshold:
        return None

    existing = SecurityEvent.query.filter(
        SecurityEvent.event_type == "REPEATED_UNAUTHORIZED_ACCESS",
        SecurityEvent.source_ip == ip_address,
        SecurityEvent.event_status == "OPEN",
        SecurityEvent.created_at >= since,
    ).first()
    if existing is not None:
        return None

    return create_security_alert(
        user_id=user_id,
        event_type="REPEATED_UNAUTHORIZED_ACCESS",
        severity="HIGH",
        description=f"Detected {count} unauthorized access attempts within {window_minutes} minutes.",
        source_ip=ip_address,
        resource_type="SECURITY",
        resource_id=ip_address or str(user_id),
    )

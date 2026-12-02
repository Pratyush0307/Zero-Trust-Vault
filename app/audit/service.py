"""Centralized audit & security event facade used across all application phases."""

from typing import Any

from app.security.audit.chain_service import append_audit_event
from app.services.security_monitoring.alert_service import create_security_alert
from app.services.security_monitoring.detection_service import (
    evaluate_login_failure_pattern,
    evaluate_unauthorized_access_pattern,
)


def record_auth_audit_event(
    *,
    user_id: int | None,
    action: str,
    resource_type: str,
    resource_id: str | None,
    ip_address: str | None,
    user_agent: str | None,
    details: dict[str, Any],
) -> None:
    """Persist an event onto the SHA-256 hash chain and run pattern detection."""
    append_audit_event(
        user_id=user_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        ip_address=ip_address,
        user_agent=user_agent,
        details=details,
    )

    if action == "LOGIN_FAILED":
        evaluate_login_failure_pattern(ip_address=ip_address)
    elif action in {
        "UNAUTHORIZED_ACCESS_ATTEMPT",
        "FILE_DOWNLOAD_DENIED",
        "EXTERNAL_SHARE_ACCESS_DENIED",
    }:
        evaluate_unauthorized_access_pattern(user_id=user_id, ip_address=ip_address)


def record_security_event(
    *,
    user_id: int | None,
    event_type: str,
    severity: str,
    description: str,
    source_ip: str | None,
    resource_type: str | None = None,
    resource_id: str | None = None,
) -> None:
    """Persist a security alert to `security_events`."""
    create_security_alert(
        user_id=user_id,
        event_type=event_type,
        severity=severity,
        description=description,
        source_ip=source_ip,
        resource_type=resource_type,
        resource_id=resource_id,
    )

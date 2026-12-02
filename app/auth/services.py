"""Authentication business logic, lockout enforcement, and audit logging."""

from datetime import timedelta
from flask import current_app
from sqlalchemy import or_
from sqlalchemy.exc import IntegrityError

from app.audit.service import record_auth_audit_event, record_security_event
from app.extensions import db
from app.models._base import utc_now
from app.models.login_attempt import LoginAttempt
from app.models.user import User
from app.security.password import hash_password, needs_rehash, verify_password


def register_user(
    *,
    username: str,
    email: str,
    full_name: str,
    password: str,
    ip_address: str | None,
    user_agent: str | None,
) -> tuple[bool, User | None, str | None]:
    """Register a new standard USER account with Argon2id password hashing."""
    clean_username = username.strip()
    clean_email = email.strip().lower()
    clean_full_name = full_name.strip()

    if User.query.filter_by(username=clean_username).first() is not None:
        return False, None, "Username is already taken."
    if User.query.filter_by(email=clean_email).first() is not None:
        return False, None, "An account with this email already exists."

    user = User(
        username=clean_username,
        email=clean_email,
        full_name=clean_full_name,
        password_hash=hash_password(password),
        role="USER",
        account_status="ACTIVE",
    )

    try:
        db.session.add(user)
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return False, None, "Unable to complete registration with those details."

    record_auth_audit_event(
        user_id=user.id,
        action="USER_REGISTERED",
        resource_type="USER",
        resource_id=str(user.id),
        ip_address=ip_address,
        user_agent=user_agent,
        details={"username": user.username, "role": user.role},
    )
    return True, user, None


def _is_locked_out(attempt_key: str) -> bool:
    """Return True if recent failed login attempts exceed the configured threshold."""
    max_attempts = int(current_app.config.get("MAX_FAILED_LOGIN_ATTEMPTS", 5))
    lockout_minutes = int(current_app.config.get("LOGIN_LOCKOUT_MINUTES", 15))
    window_start = utc_now() - timedelta(minutes=lockout_minutes)

    recent_failures = (
        LoginAttempt.query.filter(
            LoginAttempt.email == attempt_key,
            LoginAttempt.success.is_(False),
            LoginAttempt.attempted_at >= window_start,
        ).count()
    )
    return recent_failures >= max_attempts


def _record_login_attempt(
    *, attempt_key: str, ip_address: str | None, success: bool, user_agent: str | None
) -> None:
    """Persist a login attempt record without storing passwords."""
    attempt = LoginAttempt(
        email=attempt_key[:255],
        ip_address=(ip_address or "unknown")[:45],
        success=success,
        user_agent=(user_agent or "")[:512] or None,
    )
    db.session.add(attempt)
    db.session.commit()


def authenticate_user(
    *,
    identifier: str,
    password: str,
    ip_address: str | None,
    user_agent: str | None,
) -> tuple[bool, User | None, str | None]:
    """Authenticate a user by username or email with lockout and status checks."""
    raw_identifier = identifier.strip()
    norm_identifier = raw_identifier.lower()

    user = User.query.filter(
        or_(User.username == raw_identifier, User.email == norm_identifier)
    ).first()

    attempt_key = user.email if user is not None else norm_identifier

    if _is_locked_out(attempt_key):
        _record_login_attempt(
            attempt_key=attempt_key,
            ip_address=ip_address,
            success=False,
            user_agent=user_agent,
        )
        record_auth_audit_event(
            user_id=user.id if user else None,
            action="ACCOUNT_LOCKOUT",
            resource_type="USER",
            resource_id=str(user.id) if user else None,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"reason": "failed_attempt_threshold_exceeded"},
        )
        record_security_event(
            user_id=user.id if user else None,
            event_type="LOGIN_LOCKOUT_TRIGGERED",
            severity="HIGH",
            description="Repeated failed login attempts triggered temporary lockout.",
            source_ip=ip_address,
            resource_type="USER",
            resource_id=str(user.id) if user else None,
        )
        return (
            False,
            None,
            "Too many failed login attempts. Please try again later.",
        )

    if user is None or not verify_password(password, user.password_hash):
        _record_login_attempt(
            attempt_key=attempt_key,
            ip_address=ip_address,
            success=False,
            user_agent=user_agent,
        )
        record_auth_audit_event(
            user_id=user.id if user else None,
            action="LOGIN_FAILED",
            resource_type="USER",
            resource_id=str(user.id) if user else None,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"reason": "invalid_credentials"},
        )
        return False, None, "Invalid username/email or password."

    if user.account_status != "ACTIVE":
        _record_login_attempt(
            attempt_key=attempt_key,
            ip_address=ip_address,
            success=False,
            user_agent=user_agent,
        )
        record_auth_audit_event(
            user_id=user.id,
            action="LOGIN_BLOCKED_INACTIVE",
            resource_type="USER",
            resource_id=str(user.id),
            ip_address=ip_address,
            user_agent=user_agent,
            details={"account_status": user.account_status},
        )
        return (
            False,
            None,
            "Unable to sign in with this account. Please contact an administrator.",
        )

    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)

    user.last_login = utc_now()
    db.session.commit()

    _record_login_attempt(
        attempt_key=attempt_key,
        ip_address=ip_address,
        success=True,
        user_agent=user_agent,
    )
    record_auth_audit_event(
        user_id=user.id,
        action="LOGIN_SUCCESS",
        resource_type="USER",
        resource_id=str(user.id),
        ip_address=ip_address,
        user_agent=user_agent,
        details={"role": user.role},
    )
    return True, user, None

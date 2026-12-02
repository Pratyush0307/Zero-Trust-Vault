"""External share link lifecycle, validation, and atomic access authorization."""

from datetime import datetime, timedelta
from flask import current_app

from app.audit.service import record_auth_audit_event, record_security_event
from app.extensions import db
from app.models._base import utc_now
from app.models.external_share_link import ExternalShareLink
from app.models.file import File
from app.services.external_sharing.otp_service import is_otp_configured
from app.services.external_sharing.password_service import (
    hash_link_password,
    verify_link_password,
)
from app.services.external_sharing.token_service import (
    generate_share_token,
    hash_share_token,
    is_valid_token_format,
    verify_share_token_hash,
)
from app.sharing.permissions import _resolve_file
from app.sharing.validators import (
    ensure_utc,
    parse_optional_expiration,
    validate_permission_type,
)


class ExternalShareError(Exception):
    """Domain error for external share link operations."""

    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def create_external_share_link(
    *,
    owner_id: int,
    file_id: int | str,
    expires_at: str | datetime | None = None,
    password: str | None = None,
    max_access_count: int | None = None,
    permission_type: str = "DOWNLOAD",
    otp_required: bool = False,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> tuple[ExternalShareLink, str]:
    """Create a new external share link; returns (link_record, raw_token_once)."""
    if otp_required and not is_otp_configured():
        raise ExternalShareError(
            "OTP verification is not configured because no email delivery service is available.",
            400,
        )

    file_rec = _resolve_file(file_id)
    if file_rec is None:
        raise ExternalShareError("File not found.", 404)

    if file_rec.owner_id != owner_id:
        record_auth_audit_event(
            user_id=owner_id,
            action="UNAUTHORIZED_SHARING_ATTEMPT",
            resource_type="FILE",
            resource_id=file_rec.file_uuid,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"reason": "non_owner_external_link_create"},
        )
        record_security_event(
            user_id=owner_id,
            event_type="UNAUTHORIZED_SHARING_ATTEMPT",
            severity="MEDIUM",
            description="Non-owner attempted to create an external share link.",
            source_ip=ip_address,
            resource_type="FILE",
            resource_id=file_rec.file_uuid,
        )
        raise ExternalShareError("You are not authorized to share this file.", 403)

    try:
        clean_perm = validate_permission_type(permission_type)
        parsed_exp = parse_optional_expiration(expires_at)
    except ValueError as exc:
        raise ExternalShareError(str(exc), 400) from exc

    now = utc_now()
    default_hours = int(current_app.config.get("EXTERNAL_SHARE_DEFAULT_LIFETIME_HOURS", 24))
    max_hours = int(current_app.config.get("EXTERNAL_SHARE_MAX_LIFETIME_HOURS", 168))

    if parsed_exp is None:
        parsed_exp = now + timedelta(hours=default_hours)
    elif parsed_exp > now + timedelta(hours=max_hours):
        raise ExternalShareError(
            f"Expiration cannot exceed {max_hours} hours from now.", 400
        )

    max_allowed_count = int(current_app.config.get("EXTERNAL_SHARE_MAX_ACCESS_COUNT", 100))
    if max_access_count is not None:
        try:
            max_access_count = int(max_access_count)
        except (TypeError, ValueError) as exc:
            raise ExternalShareError("Invalid max access count.", 400) from exc
        if max_access_count < 1 or max_access_count > max_allowed_count:
            raise ExternalShareError(
                f"Max access count must be between 1 and {max_allowed_count}.", 400
            )

    pw_hash = None
    if password is not None and password.strip():
        try:
            pw_hash = hash_link_password(password.strip())
        except ValueError as exc:
            raise ExternalShareError(str(exc), 400) from exc

    raw_token = generate_share_token()
    token_hash = hash_share_token(raw_token)

    link = ExternalShareLink(
        file_id=file_rec.id,
        created_by=owner_id,
        token_hash=token_hash,
        permission_type=clean_perm,
        expires_at=parsed_exp,
        max_access_count=max_access_count,
        access_count=0,
        password_hash=pw_hash,
        is_revoked=False,
    )
    db.session.add(link)
    db.session.commit()

    record_auth_audit_event(
        user_id=owner_id,
        action="EXTERNAL_SHARE_CREATED",
        resource_type="EXTERNAL_SHARE_LINK",
        resource_id=str(link.id),
        ip_address=ip_address,
        user_agent=user_agent,
        details={
            "file_uuid": file_rec.file_uuid,
            "permission_type": clean_perm,
            "password_protected": bool(pw_hash),
            "max_access_count": max_access_count,
        },
    )
    return link, raw_token


def validate_external_share_link(
    token: str,
    *,
    ip_address: str | None = None,
    user_agent: str | None = None,
    check_limit: bool = True,
) -> ExternalShareLink | None:
    """Validate token format, hash match, revocation, expiry, access limit, and file."""
    if not is_valid_token_format(token):
        record_auth_audit_event(
            user_id=None,
            action="EXTERNAL_SHARE_ACCESS_DENIED",
            resource_type="EXTERNAL_SHARE_LINK",
            resource_id=None,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"reason": "invalid_token_format"},
        )
        return None

    token_hash = hash_share_token(token)
    link = ExternalShareLink.query.filter_by(token_hash=token_hash).first()
    if link is None or not verify_share_token_hash(token, link.token_hash):
        record_auth_audit_event(
            user_id=None,
            action="EXTERNAL_SHARE_ACCESS_DENIED",
            resource_type="EXTERNAL_SHARE_LINK",
            resource_id=None,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"reason": "token_not_found"},
        )
        return None

    if link.is_revoked:
        record_auth_audit_event(
            user_id=None,
            action="EXTERNAL_SHARE_ACCESS_DENIED",
            resource_type="EXTERNAL_SHARE_LINK",
            resource_id=str(link.id),
            ip_address=ip_address,
            user_agent=user_agent,
            details={"reason": "revoked"},
        )
        return None

    if ensure_utc(link.expires_at) <= utc_now():
        record_auth_audit_event(
            user_id=None,
            action="EXTERNAL_SHARE_EXPIRED",
            resource_type="EXTERNAL_SHARE_LINK",
            resource_id=str(link.id),
            ip_address=ip_address,
            user_agent=user_agent,
            details={"reason": "expired"},
        )
        return None

    if check_limit and link.max_access_count is not None and link.access_count >= link.max_access_count:
        record_auth_audit_event(
            user_id=None,
            action="EXTERNAL_SHARE_ACCESS_LIMIT_REACHED",
            resource_type="EXTERNAL_SHARE_LINK",
            resource_id=str(link.id),
            ip_address=ip_address,
            user_agent=user_agent,
            details={"reason": "max_access_count_reached"},
        )
        return None

    if link.file is None or link.file.file_status != "ACTIVE":
        record_auth_audit_event(
            user_id=None,
            action="EXTERNAL_SHARE_ACCESS_DENIED",
            resource_type="EXTERNAL_SHARE_LINK",
            resource_id=str(link.id),
            ip_address=ip_address,
            user_agent=user_agent,
            details={"reason": "file_unavailable"},
        )
        return None

    return link


def verify_external_share_password(link: ExternalShareLink, password: str | None) -> bool:
    """Verify optional Argon2id password for an external share link."""
    return verify_link_password(password, link.password_hash)


def record_external_share_access(link_id: int) -> bool:
    """Atomically increment access_count only if link remains active and under limit."""
    now = utc_now()
    updated_rows = (
        ExternalShareLink.query.filter(
            ExternalShareLink.id == link_id,
            ExternalShareLink.is_revoked.is_(False),
            ExternalShareLink.expires_at > now,
            db.or_(
                ExternalShareLink.max_access_count.is_(None),
                ExternalShareLink.access_count < ExternalShareLink.max_access_count,
            ),
        ).update(
            {
                ExternalShareLink.access_count: ExternalShareLink.access_count + 1,
                ExternalShareLink.last_accessed_at: now,
            },
            synchronize_session=False,
        )
    )
    db.session.commit()
    return updated_rows == 1


def authorize_external_access(
    *,
    token: str,
    password: str | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> dict:
    """Centralized external access authorization workflow (deny by default)."""
    link = validate_external_share_link(
        token, ip_address=ip_address, user_agent=user_agent
    )
    if link is None:
        return {"authorized": False, "reason": "unavailable"}

    if link.requires_password and not verify_external_share_password(link, password):
        record_auth_audit_event(
            user_id=None,
            action="EXTERNAL_SHARE_PASSWORD_FAILED",
            resource_type="EXTERNAL_SHARE_LINK",
            resource_id=str(link.id),
            ip_address=ip_address,
            user_agent=user_agent,
            details={"reason": "invalid_password"},
        )
        record_security_event(
            user_id=None,
            event_type="EXTERNAL_SHARE_PASSWORD_FAILED",
            severity="LOW",
            description="Incorrect password supplied for external share link.",
            source_ip=ip_address,
            resource_type="EXTERNAL_SHARE_LINK",
            resource_id=str(link.id),
        )
        return {"authorized": False, "reason": "invalid_password"}

    if not record_external_share_access(link.id):
        record_auth_audit_event(
            user_id=None,
            action="EXTERNAL_SHARE_ACCESS_LIMIT_REACHED",
            resource_type="EXTERNAL_SHARE_LINK",
            resource_id=str(link.id),
            ip_address=ip_address,
            user_agent=user_agent,
            details={"reason": "concurrent_limit_or_revoked"},
        )
        return {"authorized": False, "reason": "unavailable"}

    permissions = (
        ["VIEW", "DOWNLOAD"]
        if link.permission_type == "VIEW_DOWNLOAD"
        else [link.permission_type]
    )
    record_auth_audit_event(
        user_id=None,
        action="EXTERNAL_SHARE_ACCESS_SUCCESS",
        resource_type="EXTERNAL_SHARE_LINK",
        resource_id=str(link.id),
        ip_address=ip_address,
        user_agent=user_agent,
        details={"file_id": link.file_id, "permissions": permissions},
    )
    return {
        "authorized": True,
        "share_link_id": link.id,
        "file_id": link.file_id,
        "permissions": permissions,
    }


def revoke_external_share_link(
    *,
    owner_id: int,
    link_id: int,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> ExternalShareLink:
    """Immediately revoke an external share link owned by owner_id."""
    link = db.session.get(ExternalShareLink, link_id)
    if link is None:
        raise ExternalShareError("External share link not found.", 404)

    file_rec = link.file
    if link.created_by != owner_id or file_rec is None or file_rec.owner_id != owner_id:
        record_auth_audit_event(
            user_id=owner_id,
            action="UNAUTHORIZED_SHARING_ATTEMPT",
            resource_type="EXTERNAL_SHARE_LINK",
            resource_id=str(link_id),
            ip_address=ip_address,
            user_agent=user_agent,
            details={"reason": "non_owner_external_link_revoke"},
        )
        record_security_event(
            user_id=owner_id,
            event_type="UNAUTHORIZED_EXTERNAL_REVOKE",
            severity="MEDIUM",
            description="Non-owner attempted to revoke an external share link.",
            source_ip=ip_address,
            resource_type="EXTERNAL_SHARE_LINK",
            resource_id=str(link_id),
        )
        raise ExternalShareError("You are not authorized to revoke this link.", 403)

    if not link.is_revoked:
        link.is_revoked = True
        db.session.commit()
        record_auth_audit_event(
            user_id=owner_id,
            action="EXTERNAL_SHARE_REVOKED",
            resource_type="EXTERNAL_SHARE_LINK",
            resource_id=str(link.id),
            ip_address=ip_address,
            user_agent=user_agent,
            details={"file_uuid": file_rec.file_uuid},
        )
    return link


def get_external_share_links(
    *, owner_id: int, file_id: int | str
) -> tuple[File, list[ExternalShareLink]]:
    """Return all external share links for a file owned by owner_id."""
    file_rec = _resolve_file(file_id)
    if file_rec is None:
        raise ExternalShareError("File not found.", 404)
    if file_rec.owner_id != owner_id:
        raise ExternalShareError(
            "You are not authorized to manage external links for this file.", 403
        )

    links = (
        ExternalShareLink.query.filter_by(file_id=file_rec.id)
        .order_by(ExternalShareLink.created_at.desc(), ExternalShareLink.id.desc())
        .all()
    )
    return file_rec, links

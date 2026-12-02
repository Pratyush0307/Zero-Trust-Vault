"""Internal file sharing business logic with transaction safety and audit logging."""

from datetime import datetime
from sqlalchemy import or_
from sqlalchemy.exc import IntegrityError

from app.audit.service import record_auth_audit_event, record_security_event
from app.extensions import db
from app.models._base import utc_now
from app.models.file import File
from app.models.file_permission import FilePermission
from app.models.user import User
from app.sharing.permissions import _resolve_file
from app.sharing.validators import (
    ensure_utc,
    parse_optional_expiration,
    validate_permission_type,
)


class SharingError(Exception):
    """Domain error for internal sharing operations."""

    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def search_recipients(
    *, query_str: str, current_user_id: int, limit: int = 10
) -> list[dict]:
    """Search active registered users by username or email, excluding caller."""
    cleaned = (query_str or "").strip()
    if len(cleaned) < 2:
        return []

    pattern = f"%{cleaned}%"
    users = (
        User.query.filter(
            User.account_status == "ACTIVE",
            User.id != current_user_id,
            or_(User.username.ilike(pattern), User.email.ilike(pattern)),
        )
        .order_by(User.username.asc())
        .limit(limit)
        .all()
    )
    return [
        {
            "id": u.id,
            "username": u.username,
            "full_name": u.full_name,
        }
        for u in users
    ]


def share_file(
    *,
    owner_id: int,
    file_id: int | str,
    recipient_id: int,
    permission_type: str,
    expires_at: str | datetime | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> FilePermission:
    """Grant an internal sharing permission from the file owner to a recipient."""
    file_rec = _resolve_file(file_id)
    if file_rec is None:
        raise SharingError("File not found.", 404)

    if file_rec.owner_id != owner_id:
        record_auth_audit_event(
            user_id=owner_id,
            action="UNAUTHORIZED_SHARING_ATTEMPT",
            resource_type="FILE",
            resource_id=file_rec.file_uuid,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"reason": "non_owner_share_attempt"},
        )
        record_security_event(
            user_id=owner_id,
            event_type="UNAUTHORIZED_SHARING_ATTEMPT",
            severity="MEDIUM",
            description="Non-owner attempted to share a file.",
            source_ip=ip_address,
            resource_type="FILE",
            resource_id=file_rec.file_uuid,
        )
        raise SharingError("You are not authorized to share this file.", 403)

    if int(recipient_id) == int(owner_id):
        raise SharingError("You cannot share a file with yourself.", 400)

    recipient = db.session.get(User, int(recipient_id))
    if recipient is None or not recipient.is_active:
        raise SharingError("Selected recipient account is invalid or inactive.", 404)

    try:
        clean_perm = validate_permission_type(permission_type)
        clean_exp = parse_optional_expiration(expires_at)
    except ValueError as exc:
        raise SharingError(str(exc), 400) from exc

    # Expire any stale active permission for this (file, recipient) first
    existing = (
        FilePermission.query.filter_by(
            file_id=file_rec.id,
            recipient_id=recipient.id,
            permission_status="ACTIVE",
        )
        .with_for_update()
        .first()
    )
    if existing is not None:
        if existing.expires_at is not None and ensure_utc(existing.expires_at) <= utc_now():
            existing.permission_status = "EXPIRED"
            existing.active_marker = None
            db.session.flush()
        else:
            raise SharingError(
                "An active permission already exists for this recipient. Update it instead.",
                409,
            )

    perm = FilePermission(
        file_id=file_rec.id,
        owner_id=owner_id,
        recipient_id=recipient.id,
        permission_type=clean_perm,
        expires_at=clean_exp,
        permission_status="ACTIVE",
        active_marker=True,
    )
    try:
        db.session.add(perm)
        db.session.commit()
    except IntegrityError as exc:
        db.session.rollback()
        raise SharingError(
            "An active permission already exists for this recipient.", 409
        ) from exc

    record_auth_audit_event(
        user_id=owner_id,
        action="FILE_SHARED",
        resource_type="FILE",
        resource_id=file_rec.file_uuid,
        ip_address=ip_address,
        user_agent=user_agent,
        details={
            "permission_id": perm.id,
            "recipient_id": recipient.id,
            "permission_type": clean_perm,
        },
    )
    return perm


def update_permission(
    *,
    owner_id: int,
    permission_id: int,
    new_permission_type: str,
    expires_at: str | datetime | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> FilePermission:
    """Update an active permission by archiving the old row and inserting a new active row."""
    perm = (
        FilePermission.query.filter_by(id=permission_id)
        .with_for_update()
        .first()
    )
    if perm is None:
        raise SharingError("Permission record not found.", 404)

    file_rec = perm.file
    if perm.owner_id != owner_id or file_rec is None or file_rec.owner_id != owner_id:
        record_auth_audit_event(
            user_id=owner_id,
            action="UNAUTHORIZED_PERMISSION_MODIFICATION",
            resource_type="FILE_PERMISSION",
            resource_id=str(permission_id),
            ip_address=ip_address,
            user_agent=user_agent,
            details={"reason": "non_owner_update_attempt"},
        )
        record_security_event(
            user_id=owner_id,
            event_type="UNAUTHORIZED_PERMISSION_MODIFICATION",
            severity="MEDIUM",
            description="Unauthorized user attempted to modify a file permission.",
            source_ip=ip_address,
            resource_type="FILE_PERMISSION",
            resource_id=str(permission_id),
        )
        raise SharingError("You are not authorized to modify this permission.", 403)

    if perm.permission_status != "ACTIVE":
        raise SharingError("Only active permissions can be updated.", 400)

    try:
        clean_perm = validate_permission_type(new_permission_type)
        clean_exp = parse_optional_expiration(expires_at)
    except ValueError as exc:
        raise SharingError(str(exc), 400) from exc

    now = utc_now()
    old_type = perm.permission_type
    perm.permission_status = "REVOKED"
    perm.revoked_at = now
    perm.active_marker = None
    db.session.flush()

    updated = FilePermission(
        file_id=perm.file_id,
        owner_id=owner_id,
        recipient_id=perm.recipient_id,
        permission_type=clean_perm,
        expires_at=clean_exp,
        permission_status="ACTIVE",
        active_marker=True,
    )
    try:
        db.session.add(updated)
        db.session.commit()
    except IntegrityError as exc:
        db.session.rollback()
        raise SharingError("Concurrent permission update conflict.", 409) from exc

    record_auth_audit_event(
        user_id=owner_id,
        action="PERMISSION_UPDATED",
        resource_type="FILE",
        resource_id=file_rec.file_uuid,
        ip_address=ip_address,
        user_agent=user_agent,
        details={
            "old_permission_id": perm.id,
            "new_permission_id": updated.id,
            "recipient_id": perm.recipient_id,
            "old_type": old_type,
            "new_type": clean_perm,
        },
    )
    return updated


def revoke_permission(
    *,
    owner_id: int,
    permission_id: int,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> FilePermission:
    """Immediately revoke an active permission while preserving history."""
    perm = (
        FilePermission.query.filter_by(id=permission_id)
        .with_for_update()
        .first()
    )
    if perm is None:
        raise SharingError("Permission record not found.", 404)

    file_rec = perm.file
    if perm.owner_id != owner_id or file_rec is None or file_rec.owner_id != owner_id:
        record_auth_audit_event(
            user_id=owner_id,
            action="UNAUTHORIZED_PERMISSION_MODIFICATION",
            resource_type="FILE_PERMISSION",
            resource_id=str(permission_id),
            ip_address=ip_address,
            user_agent=user_agent,
            details={"reason": "non_owner_revoke_attempt"},
        )
        record_security_event(
            user_id=owner_id,
            event_type="UNAUTHORIZED_PERMISSION_MODIFICATION",
            severity="MEDIUM",
            description="Unauthorized user attempted to revoke a file permission.",
            source_ip=ip_address,
            resource_type="FILE_PERMISSION",
            resource_id=str(permission_id),
        )
        raise SharingError("You are not authorized to revoke this permission.", 403)

    if perm.permission_status != "ACTIVE":
        raise SharingError("Permission is already revoked or expired.", 400)

    perm.permission_status = "REVOKED"
    perm.revoked_at = utc_now()
    perm.active_marker = None
    db.session.commit()

    record_auth_audit_event(
        user_id=owner_id,
        action="PERMISSION_REVOKED",
        resource_type="FILE",
        resource_id=file_rec.file_uuid,
        ip_address=ip_address,
        user_agent=user_agent,
        details={
            "permission_id": perm.id,
            "recipient_id": perm.recipient_id,
            "permission_type": perm.permission_type,
        },
    )
    return perm


def get_file_permissions(*, owner_id: int, file_id: int | str) -> tuple[File, list[FilePermission]]:
    """Return all historical and active permissions for an owner's file."""
    file_rec = _resolve_file(file_id)
    if file_rec is None:
        raise SharingError("File not found.", 404)
    if file_rec.owner_id != owner_id:
        raise SharingError("You are not authorized to manage permissions for this file.", 403)

    perms = (
        FilePermission.query.filter_by(file_id=file_rec.id)
        .order_by(FilePermission.granted_at.desc(), FilePermission.id.desc())
        .all()
    )
    return file_rec, perms


def get_shared_files(*, recipient_id: int) -> list[FilePermission]:
    """Return active, non-expired file permissions granted to recipient_id."""
    now = utc_now()
    perms = (
        FilePermission.query.join(File, FilePermission.file_id == File.id)
        .filter(
            FilePermission.recipient_id == recipient_id,
            FilePermission.permission_status == "ACTIVE",
            FilePermission.revoked_at.is_(None),
            File.file_status == "ACTIVE",
        )
        .order_by(FilePermission.granted_at.desc())
        .all()
    )
    return [
        p for p in perms
        if p.expires_at is None or ensure_utc(p.expires_at) > now
    ]

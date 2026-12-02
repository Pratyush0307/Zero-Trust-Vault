"""Centralized Zero-Trust file authorization service (deny by default)."""

from app.extensions import db
from app.models._base import utc_now
from app.models.file import File
from app.models.file_permission import FilePermission
from app.models.user import User
from app.sharing.validators import ensure_utc


def _resolve_file(file_id: int | str) -> File | None:
    """Resolve an active File by integer PK or UUID string."""
    if isinstance(file_id, int):
        return File.query.filter_by(id=file_id, file_status="ACTIVE").first()
    if isinstance(file_id, str):
        return File.query.filter_by(file_uuid=file_id, file_status="ACTIVE").first()
    return None


def is_file_owner(user_id: int | None, file_id: int | str) -> bool:
    """Return True only if user_id is an active user and owns the active file."""
    if not user_id:
        return False
    user = db.session.get(User, user_id)
    if user is None or not user.is_active:
        return False
    file_rec = _resolve_file(file_id)
    return file_rec is not None and file_rec.owner_id == user.id


def check_file_permission(
    user_id: int | None,
    file_id: int | str,
    required_permission: str,
) -> bool:
    """Zero-Trust 6-point verification for internal file access (deny by default)."""
    if not user_id:
        return False

    user = db.session.get(User, user_id)
    if user is None or not user.is_active:
        return False

    file_rec = _resolve_file(file_id)
    if file_rec is None:
        return False

    req = (required_permission or "").strip().upper()
    if req not in {"VIEW", "DOWNLOAD", "VIEW_DOWNLOAD", "MANAGE"}:
        return False

    # File owner has full access
    if file_rec.owner_id == user.id:
        return True

    # Recipients can never manage permissions or ownership
    if req == "MANAGE":
        return False

    perm = FilePermission.query.filter_by(
        file_id=file_rec.id,
        recipient_id=user.id,
        permission_status="ACTIVE",
    ).first()
    if perm is None:
        return False

    # Enforce immediate revocation and expiration even before status cleanup
    if perm.revoked_at is not None:
        return False
    if perm.expires_at is not None and ensure_utc(perm.expires_at) <= utc_now():
        return False

    if req == "VIEW":
        return perm.permission_type in {"VIEW", "VIEW_DOWNLOAD"}
    if req == "DOWNLOAD":
        return perm.permission_type in {"DOWNLOAD", "VIEW_DOWNLOAD"}
    if req == "VIEW_DOWNLOAD":
        return perm.permission_type == "VIEW_DOWNLOAD"
    return False


def expire_stale_permissions() -> int:
    """Mark active permissions whose expires_at has passed as EXPIRED (preserving rows)."""
    now = utc_now()
    stale = FilePermission.query.filter(
        FilePermission.permission_status == "ACTIVE",
        FilePermission.expires_at.isnot(None),
    ).all()

    count = 0
    for perm in stale:
        if ensure_utc(perm.expires_at) <= now:
            perm.permission_status = "EXPIRED"
            perm.active_marker = None
            count += 1
    if count:
        db.session.commit()
    return count

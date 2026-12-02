"""Centralized download authorization for internal users and external links."""

import uuid
from app.audit.service import record_auth_audit_event, record_security_event
from app.extensions import db
from app.models.file import File
from app.services.download.exceptions import (
    DownloadAuthorizationError,
    EncryptedFileNotFoundError,
)
from app.services.external_sharing.external_share_service import (
    validate_external_share_link,
)
from app.services.external_sharing.otp_service import is_otp_configured
from app.sharing.permissions import check_file_permission


def authorize_file_download(
    *,
    user_id: int | None = None,
    file_id: str | None = None,
    external_share_token: str | None = None,
    session_ext_auth: dict | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> dict:
    """Authorize an internal or external file download (deny by default)."""
    if external_share_token is not None:
        has_session_grant = bool(
            session_ext_auth and session_ext_auth.get("authorized") and session_ext_auth.get("link_id")
        )
        link = validate_external_share_link(
            external_share_token,
            ip_address=ip_address,
            user_agent=user_agent,
            check_limit=not has_session_grant,
        )
        if link is None:
            record_auth_audit_event(
                user_id=None,
                action="FILE_DOWNLOAD_DENIED",
                resource_type="EXTERNAL_SHARE_LINK",
                resource_id=None,
                ip_address=ip_address,
                user_agent=user_agent,
                details={"reason": "invalid_or_unavailable_external_link"},
            )
            raise DownloadAuthorizationError(
                "This share link is unavailable or expired.", 404
            )

        if link.permission_type not in {"DOWNLOAD", "VIEW_DOWNLOAD"}:
            record_auth_audit_event(
                user_id=None,
                action="FILE_DOWNLOAD_DENIED",
                resource_type="EXTERNAL_SHARE_LINK",
                resource_id=str(link.id),
                ip_address=ip_address,
                user_agent=user_agent,
                details={"reason": "permission_does_not_allow_download"},
            )
            raise DownloadAuthorizationError(
                "This link does not permit file downloads.", 403
            )

        if link.requires_password:
            if not session_ext_auth or session_ext_auth.get("link_id") != link.id:
                record_auth_audit_event(
                    user_id=None,
                    action="FILE_DOWNLOAD_DENIED",
                    resource_type="EXTERNAL_SHARE_LINK",
                    resource_id=str(link.id),
                    ip_address=ip_address,
                    user_agent=user_agent,
                    details={"reason": "password_verification_required"},
                )
                raise DownloadAuthorizationError(
                    "Password verification is required before downloading.", 403
                )

        if is_otp_configured() and session_ext_auth and session_ext_auth.get("otp_pending"):
            raise DownloadAuthorizationError(
                "OTP verification is required before downloading.", 403
            )

        file_rec = link.file
        if file_rec is None or file_rec.file_status != "ACTIVE":
            raise EncryptedFileNotFoundError("File not found.", 404)

        already_counted = bool(
            session_ext_auth and session_ext_auth.get("link_id") == link.id
        )
        if not already_counted and link.max_access_count is not None and link.access_count >= link.max_access_count:
            raise DownloadAuthorizationError(
                "This share link has reached its maximum access limit.", 404
            )
        return {
            "authorized": True,
            "mode": "external",
            "file": file_rec,
            "share_link": link,
            "already_counted": already_counted,
        }

    # Internal authenticated download path
    if not user_id or not file_id:
        raise DownloadAuthorizationError("Authentication is required.", 401)

    try:
        normalized_uuid = str(uuid.UUID(str(file_id)))
    except (ValueError, AttributeError) as exc:
        raise EncryptedFileNotFoundError("File not found.", 404) from exc

    file_rec = File.query.filter_by(
        file_uuid=normalized_uuid, file_status="ACTIVE"
    ).first()
    if file_rec is None:
        raise EncryptedFileNotFoundError("File not found.", 404)

    if not check_file_permission(user_id, normalized_uuid, "DOWNLOAD"):
        record_auth_audit_event(
            user_id=user_id,
            action="FILE_DOWNLOAD_DENIED",
            resource_type="FILE",
            resource_id=normalized_uuid,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"reason": "missing_download_permission"},
        )
        record_security_event(
            user_id=user_id,
            event_type="UNAUTHORIZED_DOWNLOAD_ATTEMPT",
            severity="MEDIUM",
            description="User attempted to download a file without DOWNLOAD permission.",
            source_ip=ip_address,
            resource_type="FILE",
            resource_id=normalized_uuid,
        )
        raise DownloadAuthorizationError(
            "You are not authorized to download this file.", 403
        )

    return {
        "authorized": True,
        "mode": "internal",
        "file": file_rec,
        "share_link": None,
        "already_counted": True,
    }

"""Owner and public routes for external secure sharing links (Phase 7)."""

import uuid
from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_login import current_user

from app.audit.service import record_auth_audit_event
from app.extensions import limiter
from app.models.external_share_link import ExternalShareLink
from app.models.file import File
from app.security.decorators import login_required
from app.services.download.authorization_service import authorize_file_download
from app.services.download.download_service import (
    build_secure_download_response,
    retrieve_and_decrypt_file,
)
from app.services.download.exceptions import DownloadError
from app.services.external_sharing import (
    ExternalShareError,
    authorize_external_access,
    create_external_share_link,
    get_external_share_links,
    is_otp_configured,
    record_external_share_access,
    revoke_external_share_link,
    validate_external_share_link,
)

external_sharing_bp = Blueprint("external_sharing", __name__)


def _validate_uuid(file_id: str) -> str:
    try:
        return str(uuid.UUID(file_id))
    except (ValueError, AttributeError):
        abort(404)


# ------------------------------------------------------------------
# Authenticated Owner Routes
# ------------------------------------------------------------------
@external_sharing_bp.route("/external-sharing", methods=["GET"])
@login_required
def overview():
    """List all external share links created by the authenticated owner."""
    links = (
        ExternalShareLink.query.join(File, ExternalShareLink.file_id == File.id)
        .filter(
            ExternalShareLink.created_by == current_user.id,
            File.file_status == "ACTIVE",
        )
        .order_by(ExternalShareLink.created_at.desc())
        .all()
    )
    return render_template("external_sharing/overview.html", links=links)


@external_sharing_bp.route("/external-sharing/files/<file_id>/links", methods=["GET"])
@login_required
def manage_links(file_id: str):
    """Display and create external share links for an owned file."""
    file_uuid = _validate_uuid(file_id)
    try:
        file_rec, links = get_external_share_links(
            owner_id=current_user.id, file_id=file_uuid
        )
    except ExternalShareError as exc:
        abort(exc.status_code)

    new_link_url = session.pop("new_external_link_url", None)
    return render_template(
        "external_sharing/manage_links.html",
        file=file_rec,
        links=links,
        new_link_url=new_link_url,
        otp_configured=is_otp_configured(),
        max_lifetime_hours=current_app.config.get("EXTERNAL_SHARE_MAX_LIFETIME_HOURS", 168),
        max_access_limit=current_app.config.get("EXTERNAL_SHARE_MAX_ACCESS_COUNT", 100),
    )


@external_sharing_bp.route("/external-sharing/files/<file_id>/create", methods=["POST"])
@login_required
@limiter.limit("30 per minute")
def create_link(file_id: str):
    """Generate a new external share link for an owned file."""
    file_uuid = _validate_uuid(file_id)
    expires_at = request.form.get("expires_at", "").strip() or None
    password = request.form.get("password", "").strip() or None
    max_access_raw = request.form.get("max_access_count", "").strip() or None
    permission_type = request.form.get("permission_type", "DOWNLOAD")
    otp_required = request.form.get("otp_required") == "on"

    try:
        _link, raw_token = create_external_share_link(
            owner_id=current_user.id,
            file_id=file_uuid,
            expires_at=expires_at,
            password=password,
            max_access_count=max_access_raw,
            permission_type=permission_type,
            otp_required=otp_required,
            ip_address=request.remote_addr,
            user_agent=request.user_agent.string if request.user_agent else None,
        )
        session["new_external_link_url"] = url_for(
            "external_sharing.public_access", token=raw_token, _external=True
        )
        flash("External share link generated. Copy it now — it will not be shown again.", "success")
    except ExternalShareError as exc:
        if exc.status_code in {403, 404}:
            abort(exc.status_code)
        flash(exc.message, "danger")

    return redirect(url_for("external_sharing.manage_links", file_id=file_uuid))


@external_sharing_bp.route("/external-sharing/links/<int:link_id>/revoke", methods=["POST"])
@login_required
@limiter.limit("30 per minute")
def revoke_link(link_id: int):
    """Immediately revoke an owned external share link."""
    try:
        link = revoke_external_share_link(
            owner_id=current_user.id,
            link_id=link_id,
            ip_address=request.remote_addr,
            user_agent=request.user_agent.string if request.user_agent else None,
        )
        flash("External share link revoked immediately.", "info")
        return redirect(
            url_for("external_sharing.manage_links", file_id=link.file.file_uuid)
        )
    except ExternalShareError as exc:
        if exc.status_code in {403, 404}:
            abort(exc.status_code)
        flash(exc.message, "danger")
        return redirect(url_for("external_sharing.overview"))


# ------------------------------------------------------------------
# Public Recipient Routes
# ------------------------------------------------------------------
@external_sharing_bp.route("/external-share/<token>", methods=["GET"])
@limiter.limit(lambda: current_app.config["EXTERNAL_SHARE_RATE_LIMIT"])
def public_access(token: str):
    """Public landing page for external share token validation."""
    link = validate_external_share_link(
        token,
        ip_address=request.remote_addr,
        user_agent=request.user_agent.string if request.user_agent else None,
    )
    if link is None:
        return render_template("external_sharing/unavailable.html"), 404

    if link.requires_password:
        return render_template(
            "external_sharing/access.html",
            token=token,
            requires_password=True,
            authorized=False,
        )

    result = authorize_external_access(
        token=token,
        ip_address=request.remote_addr,
        user_agent=request.user_agent.string if request.user_agent else None,
    )
    if not result.get("authorized"):
        return render_template("external_sharing/unavailable.html"), 404

    session["ext_auth"] = {"link_id": result["share_link_id"], "authorized": True}
    return render_template(
        "external_sharing/access.html",
        token=token,
        requires_password=False,
        authorized=True,
        permissions=result.get("permissions", []),
    )


@external_sharing_bp.route("/external-share/<token>/verify-password", methods=["POST"])
@limiter.limit(lambda: current_app.config["EXTERNAL_SHARE_RATE_LIMIT"])
def verify_password_route(token: str):
    """Verify optional password for a password-protected external share link."""
    password = request.form.get("password", "")
    result = authorize_external_access(
        token=token,
        password=password,
        ip_address=request.remote_addr,
        user_agent=request.user_agent.string if request.user_agent else None,
    )

    if result.get("authorized"):
        session["ext_auth"] = {"link_id": result["share_link_id"], "authorized": True}
        return render_template(
            "external_sharing/access.html",
            token=token,
            requires_password=False,
            authorized=True,
            permissions=result.get("permissions", []),
        )

    if result.get("reason") == "invalid_password":
        flash("Invalid password. Please try again.", "danger")
        return (
            render_template(
                "external_sharing/access.html",
                token=token,
                requires_password=True,
                authorized=False,
            ),
            403,
        )

    return render_template("external_sharing/unavailable.html"), 404


@external_sharing_bp.route("/external-share/<token>/verify-otp", methods=["POST"])
@limiter.limit(lambda: current_app.config["EXTERNAL_SHARE_RATE_LIMIT"])
def verify_otp_route(token: str):
    """OTP verification endpoint (returns 501 while email delivery is unconfigured)."""
    if not is_otp_configured():
        return render_template("external_sharing/unavailable.html"), 501
    return render_template("external_sharing/unavailable.html"), 404


@external_sharing_bp.route("/external-share/<token>/download", methods=["GET"])
@limiter.limit(lambda: current_app.config["EXTERNAL_SHARE_RATE_LIMIT"])
def external_download(token: str):
    """Authorize, decrypt, verify integrity, and serve an externally shared file."""
    ip_addr = request.remote_addr
    ua = request.user_agent.string if request.user_agent else None

    try:
        auth = authorize_file_download(
            external_share_token=token,
            session_ext_auth=session.get("ext_auth"),
            ip_address=ip_addr,
            user_agent=ua,
        )
        file_rec = auth["file"]
        link = auth["share_link"]
        plaintext, safe_name, mime_type = retrieve_and_decrypt_file(
            file_rec=file_rec,
            actor_user_id=None,
            external_link_id=link.id,
            ip_address=ip_addr,
            user_agent=ua,
        )
    except DownloadError as exc:
        if exc.status_code == 404:
            return render_template("external_sharing/unavailable.html"), 404
        if exc.status_code == 403:
            return render_template("errors/403.html"), 403
        flash(exc.message, "danger")
        return render_template("external_sharing/unavailable.html"), exc.status_code

    # Consume access only after decryption + integrity verification succeed
    if not auth["already_counted"]:
        if not record_external_share_access(link.id):
            return render_template("external_sharing/unavailable.html"), 404
    session.pop("ext_auth", None)

    record_auth_audit_event(
        user_id=None,
        action="EXTERNAL_FILE_DOWNLOAD_SUCCESS",
        resource_type="EXTERNAL_SHARE_LINK",
        resource_id=str(link.id),
        ip_address=ip_addr,
        user_agent=ua,
        details={"file_uuid": file_rec.file_uuid, "file_size": len(plaintext)},
    )
    return build_secure_download_response(
        plaintext=plaintext, download_name=safe_name, mime_type=mime_type
    )

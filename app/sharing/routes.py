"""Internal file sharing and permission management Blueprint routes."""

import uuid
from flask import (
    Blueprint,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)
from flask_login import current_user

from app.audit.service import record_auth_audit_event, record_security_event
from app.extensions import limiter
from app.security.decorators import login_required
from app.sharing.services import (
    SharingError,
    get_file_permissions,
    get_shared_files,
    revoke_permission,
    search_recipients,
    share_file,
    update_permission,
)

sharing_bp = Blueprint("sharing", __name__, url_prefix="/sharing")


def _validate_uuid(file_id: str) -> str:
    try:
        return str(uuid.UUID(file_id))
    except (ValueError, AttributeError):
        abort(404)


@sharing_bp.route("", methods=["GET"])
@login_required
def index():
    """Redirect to Shared With Me view."""
    return redirect(url_for("sharing.my_shared_files"))


@sharing_bp.route("/users/search", methods=["GET"])
@login_required
@limiter.limit("30 per minute")
def users_search():
    """Securely search active registered users for recipient selection."""
    query_str = request.args.get("q", "")
    if len(query_str.strip()) < 2:
        return jsonify({"users": []}), 200
    results = search_recipients(query_str=query_str, current_user_id=current_user.id)
    return jsonify({"users": results}), 200


@sharing_bp.route("/my-shared-files", methods=["GET"])
@login_required
def my_shared_files():
    """Display files actively shared with the current user."""
    shared_perms = get_shared_files(recipient_id=current_user.id)
    return render_template("sharing/shared_with_me.html", permissions=shared_perms)


@sharing_bp.route("/files/<file_id>/permissions", methods=["GET"])
@login_required
def manage_permissions(file_id: str):
    """Display sharing and permission management page for the file owner."""
    file_uuid = _validate_uuid(file_id)
    try:
        file_rec, perms = get_file_permissions(
            owner_id=current_user.id, file_id=file_uuid
        )
    except SharingError as exc:
        if exc.status_code == 403:
            record_auth_audit_event(
                user_id=current_user.id,
                action="UNAUTHORIZED_ACCESS_ATTEMPT",
                resource_type="FILE_PERMISSIONS",
                resource_id=file_uuid,
                ip_address=request.remote_addr,
                user_agent=request.user_agent.string if request.user_agent else None,
                details={"reason": "non_owner_permission_view"},
            )
            record_security_event(
                user_id=current_user.id,
                event_type="IDOR_PERMISSION_VIEW_ATTEMPT",
                severity="MEDIUM",
                description="Non-owner attempted to view file permissions.",
                source_ip=request.remote_addr,
                resource_type="FILE",
                resource_id=file_uuid,
            )
        abort(exc.status_code)

    return render_template(
        "sharing/manage_permissions.html",
        file=file_rec,
        permissions=perms,
    )


@sharing_bp.route("/files/<file_id>/share", methods=["POST"])
@login_required
@limiter.limit("30 per minute")
def share(file_id: str):
    """Grant an internal sharing permission on an owned file."""
    file_uuid = _validate_uuid(file_id)
    recipient_id_raw = request.form.get("recipient_id", "").strip()
    permission_type = request.form.get("permission_type", "")
    expires_at = request.form.get("expires_at", "").strip() or None

    try:
        recipient_id = int(recipient_id_raw)
    except ValueError:
        flash("Please select a valid recipient.", "danger")
        return redirect(url_for("sharing.manage_permissions", file_id=file_uuid))

    try:
        share_file(
            owner_id=current_user.id,
            file_id=file_uuid,
            recipient_id=recipient_id,
            permission_type=permission_type,
            expires_at=expires_at,
            ip_address=request.remote_addr,
            user_agent=request.user_agent.string if request.user_agent else None,
        )
        flash("File shared successfully.", "success")
    except SharingError as exc:
        if exc.status_code in {403, 404}:
            abort(exc.status_code)
        flash(exc.message, "danger")

    return redirect(url_for("sharing.manage_permissions", file_id=file_uuid))


@sharing_bp.route("/permissions/<int:permission_id>/update", methods=["POST"])
@login_required
@limiter.limit("30 per minute")
def update(permission_id: int):
    """Update an active internal permission."""
    new_type = request.form.get("permission_type", "")
    expires_at = request.form.get("expires_at", "").strip() or None

    try:
        updated = update_permission(
            owner_id=current_user.id,
            permission_id=permission_id,
            new_permission_type=new_type,
            expires_at=expires_at,
            ip_address=request.remote_addr,
            user_agent=request.user_agent.string if request.user_agent else None,
        )
        flash("Permission updated successfully.", "success")
        return redirect(
            url_for("sharing.manage_permissions", file_id=updated.file.file_uuid)
        )
    except SharingError as exc:
        if exc.status_code in {403, 404}:
            abort(exc.status_code)
        flash(exc.message, "danger")
        return redirect(url_for("uploads.list_files"))


@sharing_bp.route("/permissions/<int:permission_id>/revoke", methods=["POST"])
@login_required
@limiter.limit("30 per minute")
def revoke(permission_id: int):
    """Immediately revoke an active internal permission."""
    try:
        revoked = revoke_permission(
            owner_id=current_user.id,
            permission_id=permission_id,
            ip_address=request.remote_addr,
            user_agent=request.user_agent.string if request.user_agent else None,
        )
        flash("Permission revoked immediately.", "info")
        return redirect(
            url_for("sharing.manage_permissions", file_id=revoked.file.file_uuid)
        )
    except SharingError as exc:
        if exc.status_code in {403, 404}:
            abort(exc.status_code)
        flash(exc.message, "danger")
        return redirect(url_for("uploads.list_files"))

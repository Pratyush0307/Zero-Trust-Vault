"""File upload, listing, and owner-only metadata routes (Phase 5)."""

import uuid
from flask import (
    Blueprint,
    abort,
    current_app,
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
from app.models.file import File
from app.security.decorators import login_required
from app.services.download.authorization_service import authorize_file_download
from app.services.download.download_service import (
    build_secure_download_response,
    retrieve_and_decrypt_file,
)
from app.services.download.exceptions import DownloadError
from app.sharing.permissions import check_file_permission
from app.storage.file_service import encrypt_and_store_upload

uploads_bp = Blueprint("uploads", __name__, url_prefix="/files")


@uploads_bp.route("", methods=["GET"])
@login_required
def list_files():
    """List owned active files with server-side search, filtering, sorting, and pagination."""
    q = (request.args.get("q") or "").strip()
    ext = (request.args.get("ext") or "").strip().lower()
    sort = (request.args.get("sort") or "newest").strip().lower()
    page = max(1, request.args.get("page", 1, type=int))

    query = File.query.filter_by(owner_id=current_user.id, file_status="ACTIVE")
    if q:
        query = query.filter(File.original_filename.ilike(f"%{q}%"))
    if ext:
        query = query.filter(File.file_extension == ext)

    if sort == "oldest":
        query = query.order_by(File.created_at.asc())
    elif sort == "name":
        query = query.order_by(File.original_filename.asc())
    elif sort == "size":
        query = query.order_by(File.file_size.desc())
    else:
        query = query.order_by(File.created_at.desc())

    pagination = query.paginate(page=page, per_page=10, error_out=False)
    allowed_exts = sorted(current_app.config.get("ALLOWED_FILE_EXTENSIONS", ()))
    return render_template(
        "files/list.html",
        files=pagination.items,
        pagination=pagination,
        q=q,
        ext=ext,
        sort=sort,
        allowed_extensions=allowed_exts,
    )


@uploads_bp.route("/upload", methods=["GET", "POST"])
@login_required
@limiter.limit(lambda: current_app.config["UPLOAD_RATE_LIMIT"], methods=["POST"])
def upload_file():
    """Handle authenticated encrypted file uploads."""
    allowed_exts = sorted(current_app.config.get("ALLOWED_FILE_EXTENSIONS", ()))
    max_mb = round(current_app.config.get("MAX_CONTENT_LENGTH", 25 * 1024 * 1024) / (1024 * 1024), 2)

    if request.method == "POST":
        is_ajax = (
            request.headers.get("X-Requested-With") == "XMLHttpRequest"
            or request.accept_mimetypes.best == "application/json"
        )
        uploaded = request.files.get("file")
        ok, file_record, error = encrypt_and_store_upload(
            file_storage=uploaded,
            owner=current_user,
            ip_address=request.remote_addr,
            user_agent=request.user_agent.string if request.user_agent else None,
        )
        if ok and file_record is not None:
            if is_ajax:
                return jsonify(
                    {
                        "success": True,
                        "message": "File encrypted and uploaded securely.",
                        "file_id": file_record.file_uuid,
                        "redirect_url": url_for(
                            "uploads.file_details", file_id=file_record.file_uuid
                        ),
                    }
                ), 200
            flash("File encrypted and uploaded securely.", "success")
            return redirect(url_for("uploads.file_details", file_id=file_record.file_uuid))

        safe_err = error or "File upload could not be completed. Please try again."
        if is_ajax:
            status = 500 if "configuration error" in safe_err or "could not be completed" in safe_err else 400
            return jsonify({"success": False, "message": safe_err}), status
        flash(safe_err, "danger")

    return render_template(
        "files/upload.html",
        allowed_extensions=allowed_exts,
        max_size_mb=max_mb,
    )


@uploads_bp.route("/<file_id>/details", methods=["GET"])
@login_required
def file_details(file_id: str):
    """Display safe metadata for a file owned by the authenticated user."""
    try:
        normalized_uuid = str(uuid.UUID(file_id))
    except (ValueError, AttributeError):
        abort(404)

    file_record = File.query.filter_by(
        file_uuid=normalized_uuid, file_status="ACTIVE"
    ).first()
    if file_record is None:
        abort(404)

    if not check_file_permission(current_user.id, file_record.file_uuid, "VIEW"):
        record_auth_audit_event(
            user_id=current_user.id,
            action="UNAUTHORIZED_ACCESS_ATTEMPT",
            resource_type="FILE",
            resource_id=normalized_uuid,
            ip_address=request.remote_addr,
            user_agent=request.user_agent.string if request.user_agent else None,
            details={"reason": "unauthorized_metadata_access"},
        )
        record_security_event(
            user_id=current_user.id,
            event_type="IDOR_FILE_METADATA_ATTEMPT",
            severity="MEDIUM",
            description="User attempted to view metadata of a file without VIEW permission.",
            source_ip=request.remote_addr,
            resource_type="FILE",
            resource_id=normalized_uuid,
        )
        abort(403)

    can_download = check_file_permission(
        current_user.id, file_record.file_uuid, "DOWNLOAD"
    )
    return render_template(
        "files/details.html", file=file_record, can_download=can_download
    )


@uploads_bp.route("/<file_id>/download", methods=["GET"])
@login_required
@limiter.limit("30 per minute")
def download_file(file_id: str):
    """Authorize, decrypt, verify integrity, and serve an owned or shared file."""
    ip_addr = request.remote_addr
    ua = request.user_agent.string if request.user_agent else None

    record_auth_audit_event(
        user_id=current_user.id,
        action="FILE_DOWNLOAD_REQUESTED",
        resource_type="FILE",
        resource_id=file_id,
        ip_address=ip_addr,
        user_agent=ua,
        details={"mode": "internal"},
    )

    try:
        auth = authorize_file_download(
            user_id=current_user.id,
            file_id=file_id,
            ip_address=ip_addr,
            user_agent=ua,
        )
        file_rec = auth["file"]
        plaintext, safe_name, mime_type = retrieve_and_decrypt_file(
            file_rec=file_rec,
            actor_user_id=current_user.id,
            external_link_id=None,
            ip_address=ip_addr,
            user_agent=ua,
        )
    except DownloadError as exc:
        if exc.status_code in {401, 403, 404}:
            abort(exc.status_code)
        flash(exc.message, "danger")
        return redirect(url_for("uploads.list_files"))

    record_auth_audit_event(
        user_id=current_user.id,
        action="FILE_DOWNLOAD_SUCCESS",
        resource_type="FILE",
        resource_id=file_rec.file_uuid,
        ip_address=ip_addr,
        user_agent=ua,
        details={"file_size": len(plaintext)},
    )
    return build_secure_download_response(
        plaintext=plaintext, download_name=safe_name, mime_type=mime_type
    )

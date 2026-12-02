"""Admin blueprint routes protected by RBAC, including Security Monitoring."""

from datetime import datetime, timezone
from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user
from sqlalchemy import func, or_

from app.audit.service import record_auth_audit_event, record_security_event
from app.extensions import db
from app.models._base import utc_now
from app.models.audit_checkpoint import AuditCheckpoint
from app.models.audit_log import AuditLog
from app.models.external_share_link import ExternalShareLink
from app.models.file import File
from app.models.file_permission import FilePermission
from app.models.security_event import SecurityEvent
from app.models.user import User
from app.security.audit.checkpoint_service import verify_checkpoint_signature
from app.security.audit.exceptions import CheckpointError
from app.security.audit.verification_service import verify_audit_chain
from app.security.decorators import admin_required
from app.services.security_monitoring.alert_service import review_security_event

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")


def _parse_date_filter(raw: str | None) -> datetime | None:
    if not raw or not raw.strip():
        return None
    try:
        dt = datetime.fromisoformat(raw.strip())
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


@admin_bp.route("/dashboard", methods=["GET"])
@admin_required
def dashboard():
    """Admin dashboard with real database-backed system metrics."""
    record_auth_audit_event(
        user_id=current_user.id,
        action="ADMIN_DASHBOARD_ACCESS",
        resource_type="ADMIN_DASHBOARD",
        resource_id="/admin/dashboard",
        ip_address=request.remote_addr,
        user_agent=request.user_agent.string if request.user_agent else None,
        details={"role": current_user.role},
    )
    metrics = {
        "total_users": User.query.count(),
        "active_users": User.query.filter_by(account_status="ACTIVE").count(),
        "total_files": File.query.filter_by(file_status="ACTIVE").count(),
        "total_storage_bytes": int(
            db.session.query(func.coalesce(func.sum(File.file_size), 0))
            .filter(File.file_status == "ACTIVE")
            .scalar()
            or 0
        ),
        "total_internal_shares": FilePermission.query.filter_by(
            permission_status="ACTIVE"
        ).count(),
        "active_external_links": ExternalShareLink.query.filter(
            ExternalShareLink.is_revoked.is_(False),
            ExternalShareLink.expires_at > utc_now(),
        ).count(),
        "total_audit_events": AuditLog.query.count(),
        "unresolved_alerts": SecurityEvent.query.filter_by(event_status="OPEN").count(),
    }
    return render_template("admin/dashboard.html", metrics=metrics)


@admin_bp.route("/users", methods=["GET"])
@admin_required
def users_list():
    """Paginated, searchable user management list."""
    q = (request.args.get("q") or "").strip()
    page = max(1, request.args.get("page", 1, type=int))

    query = User.query
    if q:
        query = query.filter(
            or_(User.username.ilike(f"%{q}%"), User.email.ilike(f"%{q}%"))
        )
    pagination = query.order_by(User.created_at.desc()).paginate(
        page=page, per_page=20, error_out=False
    )
    return render_template("admin/users.html", pagination=pagination, q=q)


@admin_bp.route("/users/<int:user_id>/status", methods=["POST"])
@admin_required
def change_user_status(user_id: int):
    """Activate, suspend, or disable a user account (never escalates role)."""
    new_status = (request.form.get("account_status") or "").strip().upper()
    if new_status not in {"ACTIVE", "SUSPENDED", "DISABLED"}:
        flash("Invalid account status.", "danger")
        return redirect(url_for("admin.users_list"))

    target = db.session.get(User, user_id)
    if target is None:
        flash("User not found.", "warning")
        return redirect(url_for("admin.users_list"))

    if target.id == current_user.id and new_status != "ACTIVE":
        flash("You cannot deactivate your own admin account.", "danger")
        return redirect(url_for("admin.users_list"))

    old_status = target.account_status
    target.account_status = new_status
    db.session.commit()

    record_auth_audit_event(
        user_id=current_user.id,
        action="ADMIN_USER_STATUS_CHANGED",
        resource_type="USER",
        resource_id=str(target.id),
        ip_address=request.remote_addr,
        user_agent=request.user_agent.string if request.user_agent else None,
        details={"old_status": old_status, "new_status": new_status},
    )
    flash(f"Updated status for {target.username} to {new_status}.", "success")
    return redirect(url_for("admin.users_list"))


@admin_bp.route("/files", methods=["GET"])
@admin_required
def files_overview():
    """Safe administrative file metadata overview (no plaintext access)."""
    page = max(1, request.args.get("page", 1, type=int))
    pagination = (
        File.query.filter_by(file_status="ACTIVE")
        .order_by(File.created_at.desc())
        .paginate(page=page, per_page=20, error_out=False)
    )
    return render_template("admin/files.html", pagination=pagination)


@admin_bp.route("/security", methods=["GET"])
@admin_required
def security_overview():
    """Security monitoring overview with aggregate metrics."""
    date_from = _parse_date_filter(request.args.get("date_from"))
    date_to = _parse_date_filter(request.args.get("date_to"))

    audit_q = AuditLog.query
    sec_q = SecurityEvent.query
    if date_from:
        audit_q = audit_q.filter(AuditLog.created_at >= date_from)
        sec_q = sec_q.filter(SecurityEvent.created_at >= date_from)
    if date_to:
        audit_q = audit_q.filter(AuditLog.created_at <= date_to)
        sec_q = sec_q.filter(SecurityEvent.created_at <= date_to)

    metrics = {
        "total_audit_events": audit_q.count(),
        "successful_logins": audit_q.filter(AuditLog.action == "LOGIN_SUCCESS").count(),
        "failed_logins": audit_q.filter(AuditLog.action == "LOGIN_FAILED").count(),
        "file_uploads": audit_q.filter(AuditLog.action == "FILE_UPLOAD_SUCCEEDED").count(),
        "file_downloads": audit_q.filter(
            AuditLog.action.in_(["FILE_DOWNLOAD_SUCCESS", "EXTERNAL_FILE_DOWNLOAD_SUCCESS"])
        ).count(),
        "permission_changes": audit_q.filter(
            AuditLog.action.in_(["FILE_SHARED", "PERMISSION_UPDATED", "PERMISSION_REVOKED"])
        ).count(),
        "external_shares": audit_q.filter(
            AuditLog.action.in_(["EXTERNAL_SHARE_CREATED", "EXTERNAL_SHARE_ACCESS_SUCCESS"])
        ).count(),
        "unauthorized_attempts": audit_q.filter(
            AuditLog.action.in_(["UNAUTHORIZED_ACCESS_ATTEMPT", "FILE_DOWNLOAD_DENIED"])
        ).count(),
        "unresolved_alerts": sec_q.filter(SecurityEvent.event_status == "OPEN").count(),
    }
    return render_template("admin/security_overview.html", metrics=metrics)


@admin_bp.route("/security/audit-logs", methods=["GET"])
@admin_required
def audit_logs():
    """Paginated, filterable Audit Log Explorer."""
    page = max(1, request.args.get("page", 1, type=int))
    action_filter = (request.args.get("action") or "").strip()
    actor_filter = request.args.get("actor_id", type=int)
    date_from = _parse_date_filter(request.args.get("date_from"))
    date_to = _parse_date_filter(request.args.get("date_to"))

    query = AuditLog.query
    if action_filter:
        query = query.filter(AuditLog.action == action_filter)
    if actor_filter is not None:
        query = query.filter(AuditLog.user_id == actor_filter)
    if date_from:
        query = query.filter(AuditLog.created_at >= date_from)
    if date_to:
        query = query.filter(AuditLog.created_at <= date_to)

    pagination = query.order_by(AuditLog.id.desc()).paginate(page=page, per_page=25, error_out=False)
    return render_template(
        "admin/security_audit_logs.html",
        pagination=pagination,
        action_filter=action_filter,
        actor_filter=actor_filter,
    )


@admin_bp.route("/security/events", methods=["GET"])
@admin_required
def security_events():
    """List security events for administrative review."""
    severity_filter = (request.args.get("severity") or "").strip().upper()
    query = SecurityEvent.query
    if severity_filter in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
        query = query.filter(SecurityEvent.severity == severity_filter)

    events = query.order_by(SecurityEvent.created_at.desc(), SecurityEvent.id.desc()).limit(100).all()
    return render_template(
        "admin/security_events.html",
        events=events,
        severity_filter=severity_filter,
    )


@admin_bp.route("/security/events/<int:event_id>/review", methods=["POST"])
@admin_required
def review_event(event_id: int):
    """Mark a security event as INVESTIGATING, RESOLVED, or DISMISSED."""
    new_status = request.form.get("status", "RESOLVED")
    try:
        updated = review_security_event(
            event_id=event_id,
            admin_id=current_user.id,
            new_status=new_status,
            ip_address=request.remote_addr,
            user_agent=request.user_agent.string if request.user_agent else None,
        )
        if updated is None:
            flash("Security event not found.", "warning")
        else:
            flash(f"Security event #{event_id} marked as {updated.event_status}.", "success")
    except ValueError as exc:
        flash(str(exc), "danger")
    return redirect(url_for("admin.security_events"))


@admin_bp.route("/security/audit-integrity", methods=["GET"])
@admin_required
def audit_integrity():
    """Render audit chain integrity verification page."""
    return render_template("admin/security_integrity.html", result=None)


@admin_bp.route("/security/audit-integrity/verify", methods=["POST"])
@admin_required
def verify_integrity():
    """Run read-only hash-chain and checkpoint verification."""
    ip_addr = request.remote_addr
    ua = request.user_agent.string if request.user_agent else None

    record_auth_audit_event(
        user_id=current_user.id,
        action="ADMIN_AUDIT_VERIFICATION_STARTED",
        resource_type="AUDIT_CHAIN",
        resource_id="all",
        ip_address=ip_addr,
        user_agent=ua,
        details={},
    )

    result = verify_audit_chain()
    if result["valid"]:
        record_auth_audit_event(
            user_id=current_user.id,
            action="ADMIN_AUDIT_VERIFICATION_COMPLETED",
            resource_type="AUDIT_CHAIN",
            resource_id="all",
            ip_address=ip_addr,
            user_agent=ua,
            details={
                "checked_records": result["checked_records"],
                "checkpoint_status": result["checkpoint_status"],
            },
        )
    else:
        record_auth_audit_event(
            user_id=current_user.id,
            action="ADMIN_AUDIT_VERIFICATION_FAILED",
            resource_type="AUDIT_CHAIN",
            resource_id=str(result["first_invalid_sequence"]),
            ip_address=ip_addr,
            user_agent=ua,
            details={"reason": result["reason"]},
        )
        record_security_event(
            user_id=current_user.id,
            event_type="AUDIT_CHAIN_VERIFICATION_FAILED",
            severity="CRITICAL",
            description=f"Audit chain verification failed: {result['reason']}",
            source_ip=ip_addr,
            resource_type="AUDIT_CHAIN",
            resource_id=str(result["first_invalid_sequence"]),
        )

    return render_template("admin/security_integrity.html", result=result)


@admin_bp.route("/security/checkpoints", methods=["GET"])
@admin_required
def checkpoints():
    """Display checkpoint history and signature verification status."""
    cps = AuditCheckpoint.query.order_by(
        AuditCheckpoint.sequence_number.desc(), AuditCheckpoint.id.desc()
    ).limit(50).all()

    rows = []
    for cp in cps:
        try:
            sig_status = "VALID" if verify_checkpoint_signature(cp) else "INVALID"
        except CheckpointError:
            sig_status = "KEY_UNAVAILABLE"
        rows.append(
            {
                "id": cp.id,
                "sequence_number": cp.sequence_number,
                "checkpoint_version": cp.checkpoint_version,
                "created_at": cp.created_at,
                "signature_status": sig_status,
            }
        )
    return render_template("admin/security_checkpoints.html", checkpoints=rows)

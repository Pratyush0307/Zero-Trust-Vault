"""Authentication blueprint routes (register, login, logout, dashboard)."""

from urllib.parse import urlparse
from flask import Blueprint, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user
from sqlalchemy import func

from app.audit.service import record_auth_audit_event
from app.auth.forms import LoginForm, RegisterForm
from app.auth.services import authenticate_user, register_user
from app.extensions import db, limiter
from app.models._base import utc_now
from app.models.audit_log import AuditLog
from app.models.external_share_link import ExternalShareLink
from app.models.file import File
from app.models.file_permission import FilePermission
from app.security.decorators import login_required
from app.security.session import clear_user_session, establish_user_session
from app.sharing.services import get_shared_files

auth_bp = Blueprint("auth", __name__)


def _is_safe_redirect(target: str | None) -> bool:
    """Allow only strict relative redirects within the same application."""
    if not target or "\\" in target or target.startswith("//"):
        return False
    parsed = urlparse(target)
    return parsed.scheme == "" and parsed.netloc == "" and target.startswith("/")


@auth_bp.route("/register", methods=["GET", "POST"])
@limiter.limit(lambda: current_app.config["REGISTER_RATE_LIMIT"], methods=["POST"])
def register():
    """Handle user registration."""
    if current_user.is_authenticated:
        return redirect(url_for("auth.dashboard"))

    form = RegisterForm()
    if form.validate_on_submit():
        ok, _user, error = register_user(
            username=form.username.data,
            email=form.email.data,
            full_name=form.full_name.data,
            password=form.password.data,
            ip_address=request.remote_addr,
            user_agent=request.user_agent.string if request.user_agent else None,
        )
        if ok:
            flash("Account created successfully. Please sign in.", "success")
            return redirect(url_for("auth.login"))
        flash(error or "Registration failed.", "danger")

    return render_template("auth/register.html", form=form)


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit(lambda: current_app.config["LOGIN_RATE_LIMIT"], methods=["POST"])
def login():
    """Handle user login."""
    if current_user.is_authenticated:
        return redirect(url_for("auth.dashboard"))

    form = LoginForm()
    if form.validate_on_submit():
        ok, user, error = authenticate_user(
            identifier=form.identifier.data,
            password=form.password.data,
            ip_address=request.remote_addr,
            user_agent=request.user_agent.string if request.user_agent else None,
        )
        if ok and user is not None:
            establish_user_session(user)
            flash("Signed in successfully.", "success")
            next_url = request.args.get("next")
            if _is_safe_redirect(next_url):
                return redirect(next_url)
            if user.is_admin:
                return redirect(url_for("admin.dashboard"))
            return redirect(url_for("auth.dashboard"))
        flash(error or "Authentication failed.", "danger")

    return render_template("auth/login.html", form=form)


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    """Sign out the authenticated user and clear session state."""
    uid = current_user.id
    clear_user_session()
    record_auth_audit_event(
        user_id=uid,
        action="USER_LOGOUT",
        resource_type="USER",
        resource_id=str(uid),
        ip_address=request.remote_addr,
        user_agent=request.user_agent.string if request.user_agent else None,
        details={},
    )
    flash("You have been signed out.", "info")
    return redirect(url_for("auth.login"))


@auth_bp.route("/dashboard", methods=["GET"])
@login_required
def dashboard():
    """Authenticated user dashboard with real database-backed metrics."""
    owned_q = File.query.filter_by(owner_id=current_user.id, file_status="ACTIVE")
    total_files = owned_q.count()
    storage_bytes = (
        db.session.query(func.coalesce(func.sum(File.file_size), 0))
        .filter(File.owner_id == current_user.id, File.file_status == "ACTIVE")
        .scalar()
        or 0
    )
    shared_by_me = FilePermission.query.filter_by(
        owner_id=current_user.id, permission_status="ACTIVE"
    ).count()
    shared_with_me = len(get_shared_files(recipient_id=current_user.id))
    active_external_links = ExternalShareLink.query.filter(
        ExternalShareLink.created_by == current_user.id,
        ExternalShareLink.is_revoked.is_(False),
        ExternalShareLink.expires_at > utc_now(),
    ).count()
    recent_activity = (
        AuditLog.query.filter_by(user_id=current_user.id)
        .order_by(AuditLog.id.desc())
        .limit(8)
        .all()
    )

    metrics = {
        "total_files": total_files,
        "storage_bytes": int(storage_bytes),
        "shared_by_me": shared_by_me,
        "shared_with_me": shared_with_me,
        "active_external_links": active_external_links,
    }
    return render_template(
        "dashboard/user_dashboard.html",
        metrics=metrics,
        recent_activity=recent_activity,
    )


@auth_bp.route("/profile", methods=["GET"])
@login_required
def profile():
    """User profile and account security information."""
    recent_activity = (
        AuditLog.query.filter_by(user_id=current_user.id)
        .order_by(AuditLog.id.desc())
        .limit(10)
        .all()
    )
    return render_template("profile/profile.html", recent_activity=recent_activity)

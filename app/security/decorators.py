"""Reusable authentication and Role-Based Access Control (RBAC) decorators."""

from functools import wraps
from flask import abort, request
from flask_login import current_user, login_required

from app.audit.service import record_auth_audit_event, record_security_event


def role_required(*roles: str):
    """Enforce authentication and database-backed role membership (deny by default)."""

    allowed_roles = set(roles)

    def decorator(view_func):
        @wraps(view_func)
        @login_required
        def wrapped_view(*args, **kwargs):
            if not current_user.is_active or current_user.role not in allowed_roles:
                record_auth_audit_event(
                    user_id=getattr(current_user, "id", None),
                    action="UNAUTHORIZED_ACCESS_ATTEMPT",
                    resource_type="ENDPOINT",
                    resource_id=request.path,
                    ip_address=request.remote_addr,
                    user_agent=request.user_agent.string if request.user_agent else None,
                    details={
                        "required_roles": sorted(allowed_roles),
                        "actual_role": getattr(current_user, "role", None),
                        "method": request.method,
                    },
                )
                record_security_event(
                    user_id=getattr(current_user, "id", None),
                    event_type="RBAC_ACCESS_DENIED",
                    severity="MEDIUM",
                    description=f"Unauthorized access attempt to {request.path}",
                    source_ip=request.remote_addr,
                    resource_type="ENDPOINT",
                    resource_id=request.path,
                )
                abort(403)
            return view_func(*args, **kwargs)

        return wrapped_view

    return decorator


def admin_required(view_func):
    """Restrict access exclusively to authenticated ADMIN users."""
    return role_required("ADMIN")(view_func)


__all__ = ["login_required", "role_required", "admin_required"]

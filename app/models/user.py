"""User model for authentication and role-based access control."""

from flask_login import UserMixin
from app.extensions import db
from app.models._base import PKType, utc_now


class User(UserMixin, db.Model):
    """Registered platform user."""

    __tablename__ = "users"

    id = db.Column(PKType, primary_key=True, autoincrement=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    full_name = db.Column(db.String(120), nullable=False)
    role = db.Column(
        db.Enum("USER", "ADMIN", name="user_role_enum"),
        nullable=False,
        default="USER",
        index=True,
    )
    account_status = db.Column(
        db.Enum("ACTIVE", "SUSPENDED", "DISABLED", name="account_status_enum"),
        nullable=False,
        default="ACTIVE",
        index=True,
    )
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = db.Column(
        db.DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )
    last_login = db.Column(db.DateTime(timezone=True), nullable=True)

    # Relationships
    owned_files = db.relationship(
        "File",
        foreign_keys="File.owner_id",
        back_populates="owner",
        lazy="dynamic",
    )
    received_permissions = db.relationship(
        "FilePermission",
        foreign_keys="FilePermission.recipient_id",
        back_populates="recipient",
        lazy="dynamic",
    )
    granted_permissions = db.relationship(
        "FilePermission",
        foreign_keys="FilePermission.owner_id",
        back_populates="owner",
        lazy="dynamic",
    )
    external_share_links = db.relationship(
        "ExternalShareLink",
        foreign_keys="ExternalShareLink.created_by",
        back_populates="creator",
        lazy="dynamic",
    )
    audit_logs = db.relationship(
        "AuditLog",
        foreign_keys="AuditLog.user_id",
        back_populates="user",
        passive_deletes=True,
        lazy="dynamic",
    )
    security_events = db.relationship(
        "SecurityEvent",
        foreign_keys="SecurityEvent.user_id",
        back_populates="user",
        passive_deletes=True,
        lazy="dynamic",
    )

    @property
    def is_active(self) -> bool:
        """Only ACTIVE accounts are permitted to maintain an authenticated session."""
        return self.account_status == "ACTIVE"

    @property
    def is_admin(self) -> bool:
        """Return True if the user holds the ADMIN role."""
        return self.role == "ADMIN"

    def __repr__(self) -> str:
        return f"<User id={self.id} username={self.username!r} role={self.role}>"

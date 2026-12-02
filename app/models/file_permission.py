"""FilePermission model for internal user-to-user file sharing."""

from app.extensions import db
from app.models._base import PKType, utc_now


class FilePermission(db.Model):
    """Internal file sharing permission with expiry and immediate revocation."""

    __tablename__ = "file_permissions"
    __table_args__ = (
        db.UniqueConstraint(
            "file_id",
            "recipient_id",
            "active_marker",
            name="uq_active_file_recipient_permission",
        ),
        db.Index("ix_file_perm_lookup", "file_id", "recipient_id", "permission_status"),
    )

    id = db.Column(PKType, primary_key=True, autoincrement=True)
    file_id = db.Column(
        PKType, db.ForeignKey("files.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    owner_id = db.Column(
        PKType, db.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    recipient_id = db.Column(
        PKType, db.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    permission_type = db.Column(
        db.Enum("VIEW", "DOWNLOAD", "VIEW_DOWNLOAD", name="permission_type_enum"),
        nullable=False,
    )
    granted_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=True, index=True)
    revoked_at = db.Column(db.DateTime(timezone=True), nullable=True)
    permission_status = db.Column(
        db.Enum("ACTIVE", "REVOKED", "EXPIRED", name="permission_status_enum"),
        nullable=False,
        default="ACTIVE",
        index=True,
    )
    # Set to 1 while ACTIVE; set to NULL when REVOKED/EXPIRED to preserve history
    # while preventing duplicate active permissions for the same (file_id, recipient_id).
    active_marker = db.Column(db.Boolean, nullable=True, default=True)

    # Relationships
    file = db.relationship("File", back_populates="permissions")
    owner = db.relationship(
        "User", foreign_keys=[owner_id], back_populates="granted_permissions"
    )
    recipient = db.relationship(
        "User", foreign_keys=[recipient_id], back_populates="received_permissions"
    )

    def __repr__(self) -> str:
        return (
            f"<FilePermission id={self.id} file_id={self.file_id} "
            f"recipient_id={self.recipient_id} status={self.permission_status}>"
        )

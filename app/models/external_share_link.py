"""ExternalShareLink model for token-based external file sharing."""

from datetime import timezone
from app.extensions import db
from app.models._base import PKType, utc_now


class ExternalShareLink(db.Model):
    """External share link storing only the SHA-256 hash of the share token."""

    __tablename__ = "external_share_links"

    id = db.Column(PKType, primary_key=True, autoincrement=True)
    file_id = db.Column(
        PKType, db.ForeignKey("files.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    created_by = db.Column(
        PKType, db.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    token_hash = db.Column(db.String(64), unique=True, nullable=False, index=True)
    permission_type = db.Column(
        db.Enum("VIEW", "DOWNLOAD", "VIEW_DOWNLOAD", name="ext_permission_type_enum"),
        nullable=False,
    )
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False, index=True)
    max_access_count = db.Column(db.Integer, nullable=True)
    access_count = db.Column(db.Integer, nullable=False, default=0)
    password_hash = db.Column(db.String(255), nullable=True)
    is_revoked = db.Column(db.Boolean, nullable=False, default=False, index=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    last_accessed_at = db.Column(db.DateTime(timezone=True), nullable=True)

    # Relationships
    file = db.relationship("File", back_populates="external_share_links")
    creator = db.relationship(
        "User", foreign_keys=[created_by], back_populates="external_share_links"
    )

    @property
    def requires_password(self) -> bool:
        """Return True if this link is protected by an Argon2id password."""
        return bool(self.password_hash)

    @property
    def computed_status(self) -> str:
        """Return ACTIVE, REVOKED, EXPIRED, or EXHAUSTED."""
        if self.is_revoked:
            return "REVOKED"
        exp = self.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if exp <= utc_now():
            return "EXPIRED"
        if self.max_access_count is not None and self.access_count >= self.max_access_count:
            return "EXHAUSTED"
        return "ACTIVE"

    def __repr__(self) -> str:
        return (
            f"<ExternalShareLink id={self.id} file_id={self.file_id} "
            f"revoked={self.is_revoked}>"
        )

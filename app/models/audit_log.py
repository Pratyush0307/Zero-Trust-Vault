"""AuditLog model for tamper-evident hash-chained security logging."""

from app.extensions import db
from app.models._base import PKType, utc_now


class AuditLog(db.Model):
    """Append-only hash-chained audit log entry."""

    __tablename__ = "audit_logs"
    __table_args__ = (
        db.Index("ix_audit_resource", "resource_type", "resource_id"),
    )

    id = db.Column(PKType, primary_key=True, autoincrement=True)
    user_id = db.Column(
        PKType, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    action = db.Column(db.String(64), nullable=False, index=True)
    resource_type = db.Column(db.String(64), nullable=False, index=True)
    resource_id = db.Column(db.String(64), nullable=True, index=True)
    ip_address = db.Column(db.String(45), nullable=True)
    user_agent = db.Column(db.String(512), nullable=True)
    event_details = db.Column(db.Text, nullable=False)
    previous_hash = db.Column(db.String(64), nullable=False)
    current_hash = db.Column(db.String(64), unique=True, nullable=False, index=True)
    sequence_number = db.Column(PKType, unique=True, nullable=True, index=True)
    chain_version = db.Column(db.String(16), nullable=False, default="1", server_default="1")
    created_at = db.Column(
        db.DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )

    # Relationships
    user = db.relationship("User", foreign_keys=[user_id], back_populates="audit_logs")

    def __repr__(self) -> str:
        return f"<AuditLog id={self.id} action={self.action!r} user_id={self.user_id}>"

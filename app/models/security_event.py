"""SecurityEvent model for high-severity security alerts and monitoring."""

from app.extensions import db
from app.models._base import PKType, utc_now


class SecurityEvent(db.Model):
    """High-severity security alert for admin monitoring."""

    __tablename__ = "security_events"

    id = db.Column(PKType, primary_key=True, autoincrement=True)
    user_id = db.Column(
        PKType, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    event_type = db.Column(db.String(64), nullable=False, index=True)
    severity = db.Column(
        db.Enum("LOW", "MEDIUM", "HIGH", "CRITICAL", name="security_severity_enum"),
        nullable=False,
        index=True,
    )
    description = db.Column(db.Text, nullable=False)
    source_ip = db.Column(db.String(45), nullable=True, index=True)
    resource_type = db.Column(db.String(64), nullable=True)
    resource_id = db.Column(db.String(64), nullable=True)
    created_at = db.Column(
        db.DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )
    resolved_at = db.Column(db.DateTime(timezone=True), nullable=True)
    event_status = db.Column(
        db.Enum(
            "OPEN", "INVESTIGATING", "RESOLVED", "DISMISSED",
            name="security_event_status_enum",
        ),
        nullable=False,
        default="OPEN",
        index=True,
    )

    # Relationships
    user = db.relationship("User", foreign_keys=[user_id], back_populates="security_events")

    def __repr__(self) -> str:
        return (
            f"<SecurityEvent id={self.id} type={self.event_type!r} "
            f"severity={self.severity} status={self.event_status}>"
        )

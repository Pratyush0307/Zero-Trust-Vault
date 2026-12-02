"""LoginAttempt model for brute-force tracking and authentication auditing."""

from app.extensions import db
from app.models._base import PKType, utc_now


class LoginAttempt(db.Model):
    """Persistent record of successful and failed login attempts."""

    __tablename__ = "login_attempts"
    __table_args__ = (
        db.Index("ix_login_attempts_email_ip_time", "email", "ip_address", "attempted_at"),
    )

    id = db.Column(PKType, primary_key=True, autoincrement=True)
    email = db.Column(db.String(255), nullable=False, index=True)
    ip_address = db.Column(db.String(45), nullable=False, index=True)
    success = db.Column(db.Boolean, nullable=False, default=False, index=True)
    attempted_at = db.Column(
        db.DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )
    user_agent = db.Column(db.String(512), nullable=True)

    def __repr__(self) -> str:
        return (
            f"<LoginAttempt id={self.id} email={self.email!r} "
            f"ip={self.ip_address!r} success={self.success}>"
        )

"""OTP availability check for external sharing links.

Note: No email delivery (SMTP) service is currently configured in this project.
OTP verification remains disabled by default and cannot be falsely enabled
until an authenticated email delivery provider is integrated.
"""

from flask import current_app, has_app_context


def is_otp_configured() -> bool:
    """Return True only if OTP is enabled AND an email delivery provider is configured."""
    if not has_app_context():
        return False
    enabled = bool(current_app.config.get("EXTERNAL_SHARE_OTP_ENABLED", False))
    mail_server = current_app.config.get("MAIL_SERVER")
    return bool(enabled and mail_server)

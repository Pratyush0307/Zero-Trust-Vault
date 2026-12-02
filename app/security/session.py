"""Flask-Login session configuration and fixation-safe session helpers."""

from flask import session
from flask_login import login_user, logout_user

from app.extensions import db, login_manager
from app.models.user import User


def configure_login_manager(app) -> None:
    """Configure Flask-Login security settings and user loader."""
    login_manager.login_view = "auth.login"
    login_manager.login_message = "Please sign in to access this page."
    login_manager.login_message_category = "warning"
    login_manager.session_protection = "strong"
    login_manager.init_app(app)


@login_manager.user_loader
def load_user(user_id: str) -> User | None:
    """Load an active user from the database by primary key."""
    try:
        uid = int(user_id)
    except (TypeError, ValueError):
        return None
    user = db.session.get(User, uid)
    if user is None or not user.is_active:
        return None
    return user


def establish_user_session(user: User) -> None:
    """Clear any pre-existing session state (anti-fixation) and sign user in."""
    session.clear()
    session.permanent = True
    login_user(user, remember=False, fresh=True)


def clear_user_session() -> None:
    """Log out the current user and clear all session data."""
    logout_user()
    session.clear()

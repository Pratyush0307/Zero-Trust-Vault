"""WTForms definitions for user registration and authentication."""

import re
from flask_wtf import FlaskForm
from wtforms import PasswordField, StringField, SubmitField
from wtforms.validators import DataRequired, Email, EqualTo, Length, Regexp, ValidationError


def validate_strong_password(_form, field) -> None:
    """Enforce password complexity requirements."""
    pw = field.data or ""
    if (
        len(pw) < 10
        or not re.search(r"[A-Z]", pw)
        or not re.search(r"[a-z]", pw)
        or not re.search(r"\d", pw)
        or not re.search(r"[^A-Za-z0-9]", pw)
    ):
        raise ValidationError(
            "Password must be at least 10 characters and include uppercase, "
            "lowercase, a number, and a special character."
        )


class RegisterForm(FlaskForm):
    """Public registration form (always creates USER role)."""

    username = StringField(
        "Username",
        validators=[
            DataRequired(message="Username is required."),
            Length(min=3, max=64, message="Username must be between 3 and 64 characters."),
            Regexp(
                r"^[A-Za-z0-9_-]+$",
                message="Username may only contain letters, numbers, underscores, and hyphens.",
            ),
        ],
    )
    email = StringField(
        "Email Address",
        validators=[
            DataRequired(message="Email address is required."),
            Email(message="Please enter a valid email address."),
            Length(max=255),
        ],
    )
    full_name = StringField(
        "Full Name",
        validators=[
            DataRequired(message="Full name is required."),
            Length(min=2, max=120, message="Full name must be between 2 and 120 characters."),
        ],
    )
    password = PasswordField(
        "Password",
        validators=[
            DataRequired(message="Password is required."),
            validate_strong_password,
        ],
    )
    confirm_password = PasswordField(
        "Confirm Password",
        validators=[
            DataRequired(message="Please confirm your password."),
            EqualTo("password", message="Passwords do not match."),
        ],
    )
    submit = SubmitField("Create Account")


class LoginForm(FlaskForm):
    """User login form accepting username or email."""

    identifier = StringField(
        "Username or Email",
        validators=[
            DataRequired(message="Username or email is required."),
            Length(min=3, max=255),
        ],
    )
    password = PasswordField(
        "Password",
        validators=[DataRequired(message="Password is required.")],
    )
    submit = SubmitField("Sign In")

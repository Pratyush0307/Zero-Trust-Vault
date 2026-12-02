"""Phase 3 tests for Argon2id, registration, login, sessions, RBAC, CSRF, rate limits, and audit events."""

import re
import unittest

from app import create_app
from app.extensions import db, limiter
from app.models import AuditLog, LoginAttempt, SecurityEvent, User
from app.security.password import hash_password, needs_rehash, verify_password


class Phase3AuthTests(unittest.TestCase):
    """Verify authentication, session security, RBAC, CSRF, and rate limiting."""

    def setUp(self):
        self.app = create_app("testing")
        self.app.config["MAX_FAILED_LOGIN_ATTEMPTS"] = 3
        self.app.config["LOGIN_LOCKOUT_MINUTES"] = 15
        self.app.config["LOGIN_RATE_LIMIT"] = "20 per minute"
        self.app.config["REGISTER_RATE_LIMIT"] = "20 per minute"
        with self.app.app_context():
            db.create_all()
        limiter.reset()
        self.client = self.app.test_client()

    def tearDown(self):
        limiter.reset()
        with self.app.app_context():
            db.session.remove()
            db.drop_all()

    def _get_csrf_token(self, path: str) -> str:
        resp = self.client.get(path)
        self.assertEqual(resp.status_code, 200)
        match = re.search(
            rb'name="csrf_token"[^>]*value="([^"]+)"', resp.data
        )
        self.assertIsNotNone(match, f"CSRF token not found on {path}")
        return match.group(1).decode("utf-8")

    def _register(
        self,
        username="alice",
        email="alice@example.com",
        full_name="Alice Tester",
        password="StrongPass!123",
        confirm="StrongPass!123",
        extra_data=None,
    ):
        token = self._get_csrf_token("/register")
        data = {
            "csrf_token": token,
            "username": username,
            "email": email,
            "full_name": full_name,
            "password": password,
            "confirm_password": confirm,
        }
        if extra_data:
            data.update(extra_data)
        return self.client.post("/register", data=data, follow_redirects=False)

    def _login(self, identifier, password, follow_redirects=False):
        token = self._get_csrf_token("/login")
        return self.client.post(
            "/login",
            data={
                "csrf_token": token,
                "identifier": identifier,
                "password": password,
            },
            follow_redirects=follow_redirects,
        )

    # ------------------------------------------------------------------
    # Password tests
    # ------------------------------------------------------------------
    def test_argon2id_hashing_verification_salt_and_rehash(self):
        pw = "Sup3rS3cure!Pass"
        with self.app.app_context():
            h1 = hash_password(pw)
            h2 = hash_password(pw)

            self.assertTrue(h1.startswith("$argon2id$"))
            self.assertNotEqual(h1, pw)
            self.assertNotEqual(h1, h2)
            self.assertTrue(verify_password(pw, h1))
            self.assertFalse(verify_password("WrongPass!123", h1))
            self.assertFalse(verify_password(pw, "malformed-hash"))
            self.assertFalse(needs_rehash(h1))

            # Increase time_cost in config -> needs_rehash must return True
            self.app.config["PASSWORD_HASH_TIME_COST"] = 4
            self.assertTrue(needs_rehash(h1))

    # ------------------------------------------------------------------
    # Registration tests
    # ------------------------------------------------------------------
    def test_registration_success_and_role_enforcement(self):
        resp = self._register(extra_data={"role": "ADMIN"})
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login", resp.location)

        with self.app.app_context():
            user = User.query.filter_by(username="alice").first()
            self.assertIsNotNone(user)
            self.assertEqual(user.role, "USER")
            self.assertEqual(user.account_status, "ACTIVE")
            self.assertTrue(user.password_hash.startswith("$argon2id$"))
            self.assertNotEqual(user.password_hash, "StrongPass!123")

            audit = AuditLog.query.filter_by(action="USER_REGISTERED").first()
            self.assertIsNotNone(audit)
            self.assertEqual(audit.user_id, user.id)

    def test_registration_rejects_duplicates_weak_passwords_and_mismatch(self):
        self._register()

        # Duplicate email
        r_dup_email = self._register(username="alice2", email="alice@example.com")
        self.assertEqual(r_dup_email.status_code, 200)
        self.assertIn(b"already exists", r_dup_email.data)

        # Duplicate username
        r_dup_user = self._register(username="alice", email="other@example.com")
        self.assertEqual(r_dup_user.status_code, 200)
        self.assertIn(b"already taken", r_dup_user.data)

        # Weak password
        r_weak = self._register(
            username="bob",
            email="bob@example.com",
            password="weak",
            confirm="weak",
        )
        self.assertEqual(r_weak.status_code, 200)
        self.assertIn(b"at least 10 characters", r_weak.data)

        # Password mismatch
        r_mismatch = self._register(
            username="bob",
            email="bob@example.com",
            password="StrongPass!123",
            confirm="DifferentPass!123",
        )
        self.assertEqual(r_mismatch.status_code, 200)
        self.assertIn(b"Passwords do not match", r_mismatch.data)

    # ------------------------------------------------------------------
    # Login, logout, account status & lockout tests
    # ------------------------------------------------------------------
    def test_login_logout_and_session_clearing(self):
        self._register()

        resp = self._login("alice", "StrongPass!123")
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/dashboard", resp.location)

        dash = self.client.get("/dashboard")
        self.assertEqual(dash.status_code, 200)
        self.assertIn(b"Alice Tester", dash.data)

        # Logout requires CSRF token on POST
        csrf_token = self._get_csrf_token("/dashboard")
        out = self.client.post("/logout", data={"csrf_token": csrf_token})
        self.assertEqual(out.status_code, 302)

        after_out = self.client.get("/dashboard")
        self.assertEqual(after_out.status_code, 302)
        self.assertIn("/login", after_out.location)

        with self.app.app_context():
            self.assertIsNotNone(AuditLog.query.filter_by(action="LOGIN_SUCCESS").first())
            self.assertIsNotNone(AuditLog.query.filter_by(action="USER_LOGOUT").first())

    def test_unknown_user_and_wrong_password_generic_errors(self):
        self._register()
        r_wrong = self._login("alice", "WrongPass!123")
        r_unknown = self._login("nobody@example.com", "WrongPass!123")

        self.assertEqual(r_wrong.status_code, 200)
        self.assertEqual(r_unknown.status_code, 200)
        self.assertIn(b"Invalid username/email or password.", r_wrong.data)
        self.assertIn(b"Invalid username/email or password.", r_unknown.data)
        with self.app.app_context():
            self.assertGreaterEqual(LoginAttempt.query.filter_by(success=False).count(), 2)

    def test_disabled_account_cannot_login(self):
        self._register()
        with self.app.app_context():
            user = User.query.filter_by(username="alice").first()
            user.account_status = "DISABLED"
            db.session.commit()

        resp = self._login("alice@example.com", "StrongPass!123")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Unable to sign in with this account", resp.data)
        self.assertEqual(self.client.get("/dashboard").status_code, 302)

    def test_account_lockout_after_threshold(self):
        self._register()
        for _ in range(3):
            self._login("alice", "WrongPass!123")

        # 4th attempt (even with correct password) must be locked out
        locked = self._login("alice", "StrongPass!123")
        self.assertEqual(locked.status_code, 200)
        self.assertIn(b"Too many failed login attempts", locked.data)
        with self.app.app_context():
            self.assertIsNotNone(AuditLog.query.filter_by(action="ACCOUNT_LOCKOUT").first())
            self.assertIsNotNone(
                SecurityEvent.query.filter_by(event_type="LOGIN_LOCKOUT_TRIGGERED").first()
            )

    # ------------------------------------------------------------------
    # RBAC & Authorization tests
    # ------------------------------------------------------------------
    def test_rbac_enforcement_and_privilege_escalation_prevention(self):
        # Unauthenticated access redirected
        self.assertEqual(self.client.get("/dashboard").status_code, 302)
        self.assertEqual(self.client.get("/admin/dashboard").status_code, 302)

        # Standard USER denied admin route with 403
        self._register()
        self._login("alice", "StrongPass!123")
        r_forbidden = self.client.get("/admin/dashboard?role=ADMIN")
        self.assertEqual(r_forbidden.status_code, 403)
        with self.app.app_context():
            self.assertIsNotNone(
                AuditLog.query.filter_by(action="UNAUTHORIZED_ACCESS_ATTEMPT").first()
            )
            self.assertIsNotNone(
                SecurityEvent.query.filter_by(event_type="RBAC_ACCESS_DENIED").first()
            )

            # Promote user in DB to ADMIN and access admin route
            user = User.query.filter_by(username="alice").first()
            user.role = "ADMIN"
            db.session.commit()

        r_admin = self.client.get("/admin/dashboard")
        self.assertEqual(r_admin.status_code, 200)
        self.assertIn(b"Administration Console", r_admin.data)
        with self.app.app_context():
            self.assertIsNotNone(
                AuditLog.query.filter_by(action="ADMIN_DASHBOARD_ACCESS").first()
            )

    # ------------------------------------------------------------------
    # CSRF & Rate Limit tests
    # ------------------------------------------------------------------
    def test_csrf_rejection_without_token(self):
        r_reg = self.client.post(
            "/register",
            data={"username": "nocsrf", "email": "nocsrf@example.com"},
        )
        r_login = self.client.post(
            "/login",
            data={"identifier": "alice", "password": "StrongPass!123"},
        )
        self.assertEqual(r_reg.status_code, 400)
        self.assertEqual(r_login.status_code, 400)

    def test_rate_limiting_on_login(self):
        self.app.config["LOGIN_RATE_LIMIT"] = "2 per minute"
        limiter.reset()

        for _ in range(2):
            resp = self._login("nobody", "WrongPass!123")
            self.assertEqual(resp.status_code, 200)

        token = self._get_csrf_token("/login")
        blocked = self.client.post(
            "/login",
            data={
                "csrf_token": token,
                "identifier": "nobody",
                "password": "WrongPass!123",
            },
        )
        self.assertEqual(blocked.status_code, 429)


if __name__ == "__main__":
    unittest.main()

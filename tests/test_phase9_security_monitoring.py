"""Phase 9 tests for security monitoring rules, admin dashboard, and RBAC."""

import re
import unittest

from app import create_app
from app.extensions import db, limiter
from app.models import AuditLog, SecurityEvent, User
from app.audit.service import record_auth_audit_event
from app.services.security_monitoring import evaluate_login_failure_pattern
from app.models import LoginAttempt


class Phase9SecurityMonitoringTests(unittest.TestCase):
    """Verify detection rules, admin security dashboard RBAC, and event review."""

    def setUp(self):
        self.app = create_app("testing")
        self.app.config["LOGIN_RATE_LIMIT"] = "50 per minute"
        self.app.config["REGISTER_RATE_LIMIT"] = "50 per minute"
        with self.app.app_context():
            db.create_all()
        limiter.reset()
        self.client = self.app.test_client()

    def tearDown(self):
        limiter.reset()
        with self.app.app_context():
            db.session.remove()
            db.drop_all()

    def _get_csrf(self, path: str) -> str:
        resp = self.client.get(path)
        self.assertEqual(resp.status_code, 200)
        m = re.search(rb'name="csrf_token"[^>]*value="([^"]+)"', resp.data)
        self.assertIsNotNone(m)
        return m.group(1).decode("utf-8")

    def _register_and_login(self, username: str, email: str, make_admin: bool = False):
        tok = self._get_csrf("/register")
        self.client.post(
            "/register",
            data={
                "csrf_token": tok,
                "username": username,
                "email": email,
                "full_name": username.title(),
                "password": "StrongPass!123",
                "confirm_password": "StrongPass!123",
            },
        )
        if make_admin:
            with self.app.app_context():
                u = User.query.filter_by(username=username).first()
                u.role = "ADMIN"
                db.session.commit()

        tok = self._get_csrf("/login")
        self.client.post(
            "/login",
            data={
                "csrf_token": tok,
                "identifier": username,
                "password": "StrongPass!123",
            },
        )

    def test_detection_rules_trigger_high_alerts(self):
        with self.app.app_context():
            for _ in range(5):
                db.session.add(
                    LoginAttempt(
                        email="victim@example.com",
                        ip_address="203.0.113.10",
                        success=False,
                    )
                )
            db.session.commit()

            alert = evaluate_login_failure_pattern(ip_address="203.0.113.10")
            self.assertIsNotNone(alert)
            self.assertEqual(alert.severity, "HIGH")

            for _ in range(3):
                record_auth_audit_event(
                    user_id=None,
                    action="FILE_DOWNLOAD_DENIED",
                    resource_type="FILE",
                    resource_id="f-1",
                    ip_address="203.0.113.11",
                    user_agent="pytest",
                    details={"reason": "denied"},
                )
            self.assertIsNotNone(
                SecurityEvent.query.filter_by(
                    event_type="REPEATED_UNAUTHORIZED_ACCESS"
                ).first()
            )

    def test_admin_security_dashboard_rbac_integrity_and_review(self):
        # Unauthenticated blocked
        self.assertEqual(self.client.get("/admin/security").status_code, 302)

        # Normal user blocked (403)
        self._register_and_login("bob", "bob@example.com", make_admin=False)
        for path in (
            "/admin/security",
            "/admin/security/audit-logs",
            "/admin/security/events",
            "/admin/security/audit-integrity",
            "/admin/security/checkpoints",
        ):
            self.assertEqual(self.client.get(path).status_code, 403)

        tok = self._get_csrf("/files")
        self.client.post("/logout", data={"csrf_token": tok})

        # Admin user allowed
        self._register_and_login("adminuser", "admin@example.com", make_admin=True)
        self.assertEqual(self.client.get("/admin/security").status_code, 200)
        self.assertEqual(self.client.get("/admin/security/audit-logs").status_code, 200)
        self.assertEqual(self.client.get("/admin/security/events").status_code, 200)
        self.assertEqual(self.client.get("/admin/security/checkpoints").status_code, 200)

        # Verify audit chain via POST
        tok = self._get_csrf("/admin/security/audit-integrity")
        r_ver = self.client.post(
            "/admin/security/audit-integrity/verify",
            data={"csrf_token": tok},
        )
        self.assertEqual(r_ver.status_code, 200)
        self.assertIn(b"VALID", r_ver.data)

        # Review an existing SecurityEvent (must not alter historical AuditLog hashes)
        with self.app.app_context():
            ev_id = SecurityEvent.query.first().id
            before_count = AuditLog.query.count()

        tok = self._get_csrf("/admin/security/events")
        r_rev = self.client.post(
            f"/admin/security/events/{ev_id}/review",
            data={"csrf_token": tok, "status": "RESOLVED"},
            follow_redirects=False,
        )
        self.assertEqual(r_rev.status_code, 302)
        with self.app.app_context():
            self.assertEqual(db.session.get(SecurityEvent, ev_id).event_status, "RESOLVED")
            self.assertEqual(AuditLog.query.count(), before_count + 1)


if __name__ == "__main__":
    unittest.main()

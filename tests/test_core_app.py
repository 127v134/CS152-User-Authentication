"""Phase 1 smoke tests. Run from the project root with:

    python -m unittest discover -s tests -v

They use an in-memory SQLite database, so PostgreSQL is not required.
"""
import os
import sys
import unittest

# Environment must be set BEFORE config.py is imported (it reads it at import time).
os.environ["SECRET_KEY"] = "test-secret-key-not-for-production"
os.environ["DATABASE_URL"] = "sqlite://"
os.environ["APP_ENV"] = "development"

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app, db  # noqa: E402
from app.models import LOCKOUT_MINUTES, MAX_FAILED_ATTEMPTS, User  # noqa: E402


def make_app():
    app = create_app()
    app.config["TESTING"] = True

    # CSRFProtect covers every POST, so a throwaway POST route proves it is on.
    @app.route("/_csrf-probe", methods=["POST"])
    def csrf_probe():
        return "ok"

    return app


class Phase1Tests(unittest.TestCase):
    def setUp(self):
        self.app = make_app()
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        db.drop_all()
        db.create_all()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def make_user(self, **kw):
        user = User(username=kw.get("username", "alice"),
                    email=kw.get("email", "alice@example.com"))
        user.set_password(kw.get("password", "correct horse battery"))
        db.session.add(user)
        db.session.commit()
        return user

    # ---- app + database ----
    def test_index_loads(self):
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)

    def test_users_table_created(self):
        self.assertIn("users", db.metadata.tables)
        self.assertEqual(User.query.count(), 0)

    # ---- security headers / cookies ----
    def test_security_headers_present(self):
        resp = self.client.get("/")
        self.assertIn("Content-Security-Policy", resp.headers)
        self.assertIn("default-src 'self'", resp.headers["Content-Security-Policy"])
        self.assertIn("X-Content-Type-Options", resp.headers)
        self.assertIn("X-Frame-Options", resp.headers)

    def test_cookie_flags(self):
        self.assertTrue(self.app.config["SESSION_COOKIE_HTTPONLY"])
        self.assertEqual(self.app.config["SESSION_COOKIE_SAMESITE"], "Lax")
        self.assertEqual(self.app.config["PERMANENT_SESSION_LIFETIME"].total_seconds(), 1800)

    # ---- CSRF ----
    def test_post_without_csrf_token_is_rejected(self):
        resp = self.client.post("/_csrf-probe", data={})
        self.assertEqual(resp.status_code, 400)

    # ---- passwords ----
    def test_password_is_hashed_not_plaintext(self):
        user = self.make_user(password="s3cretpassword!")
        self.assertNotEqual(user.password_hash, "s3cretpassword!")
        self.assertTrue(user.password_hash.startswith("scrypt:"))
        self.assertNotIn("s3cretpassword!", user.password_hash)

    def test_check_password(self):
        user = self.make_user(password="s3cretpassword!")
        self.assertTrue(user.check_password("s3cretpassword!"))
        self.assertFalse(user.check_password("wrong"))

    def test_same_password_gets_different_hashes(self):
        a = self.make_user(username="a", email="a@example.com", password="same-password")
        b = self.make_user(username="b", email="b@example.com", password="same-password")
        self.assertNotEqual(a.password_hash, b.password_hash)  # per-user salt

    # ---- roles ----
    def test_default_role_is_user(self):
        user = self.make_user()
        self.assertEqual(user.role, "user")
        self.assertTrue(user.has_role("user"))
        self.assertFalse(user.has_role("admin"))

    # ---- lockout ----
    def test_lockout_after_max_failed_attempts(self):
        user = self.make_user()
        for _ in range(MAX_FAILED_ATTEMPTS - 1):
            user.register_failed_attempt()
        self.assertFalse(user.is_locked())
        user.register_failed_attempt()
        self.assertTrue(user.is_locked())
        self.assertEqual(LOCKOUT_MINUTES, 15)

    def test_reset_clears_lock(self):
        user = self.make_user()
        for _ in range(MAX_FAILED_ATTEMPTS):
            user.register_failed_attempt()
        self.assertTrue(user.is_locked())
        user.reset_failed_attempts()
        self.assertFalse(user.is_locked())
        self.assertEqual(user.failed_attempts, 0)

    # ---- uniqueness ----
    def test_duplicate_email_rejected(self):
        self.make_user()
        dup = User(username="other", email="alice@example.com")
        dup.set_password("x" * 12)
        db.session.add(dup)
        with self.assertRaises(Exception):
            db.session.commit()
        db.session.rollback()

    # ---- user loader ----
    def test_user_loader(self):
        from app.models import load_user
        user = self.make_user()
        self.assertEqual(load_user(str(user.id)).id, user.id)
        self.assertIsNone(load_user("not-a-number"))
        self.assertIsNone(load_user("9999"))


if __name__ == "__main__":
    unittest.main()
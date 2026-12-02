"""Phase 3 tests: register, login, logout, lockout, and access control.

Run from the project root with:

    python -m unittest discover -s tests -v

They use an in-memory SQLite database, so PostgreSQL is not required.
Assumes forms.py provides RegistrationForm (username, email, password,
confirm_password) and LoginForm (username, password).
"""
import os
import sys
import unittest

# Environment must be set BEFORE config.py is imported (it reads it at import time).
os.environ["SECRET_KEY"] = "test-secret-key-not-for-production"
os.environ["FERNET_KEY"] = "gNPTvyQR0svE0vvqk9ik8eVxEzEKWztSQCdI7cuyZQU="  # tests only
os.environ["DATABASE_URL"] = "sqlite://"
os.environ["APP_ENV"] = "development"

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from app import create_app, db  # noqa: E402
from app.models import MAX_FAILED_ATTEMPTS, User  # noqa: E402
from config import Config  # noqa: E402

PASSWORD = "correct-horse-battery"


class TestConfig(Config):
    TESTING = True
    WTF_CSRF_ENABLED = False  # functional tests post forms without a token


class CsrfConfig(Config):
    TESTING = True
    WTF_CSRF_ENABLED = True  # real CSRF checking


class AuthTestCase(unittest.TestCase):
    config_class = TestConfig

    def setUp(self):
        self.app = create_app(self.config_class)
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        db.drop_all()
        db.create_all()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        db.engine.dispose()
        self.ctx.pop()

    # ---- helpers ----
    def add_user(self, username="alice", email=None, password=PASSWORD, role="user"):
        user = User(username=username, email=email or f"{username}@example.com", role=role)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        return user

    def register(self, **overrides):
        data = {
            "username": "alice",
            "email": "alice@example.com",
            "password": PASSWORD,
            "confirm_password": PASSWORD,
        }
        data.update(overrides)
        return self.client.post("/register", data=data)

    def login(self, username="alice", password=PASSWORD, url="/login"):
        return self.client.post(url, data={"username": username, "password": password})

    def fresh_user(self, username="alice"):
        db.session.expire_all()
        return User.query.filter_by(username=username).one()


class RegistrationTests(AuthTestCase):
    def test_register_creates_hashed_user(self):
        resp = self.register(email="Alice@Example.com")
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp.headers["Location"].endswith("/login"))
        user = self.fresh_user()
        self.assertEqual(user.email, "alice@example.com")  # normalized to lowercase
        self.assertEqual(user.role, "user")
        self.assertNotEqual(user.password_hash, PASSWORD)
        self.assertTrue(user.password_hash.startswith("scrypt:"))
        self.assertTrue(user.check_password(PASSWORD))

    def test_duplicate_username_rejected_case_insensitive(self):
        self.register()
        resp = self.register(username="ALICE", email="other@example.com")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(User.query.count(), 1)

    def test_duplicate_email_rejected(self):
        self.register()
        resp = self.register(username="bob", email="ALICE@example.com")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(User.query.count(), 1)

    def test_role_cannot_be_chosen_by_client(self):
        self.register(role="admin")
        self.assertEqual(self.fresh_user().role, "user")

    def test_short_password_rejected(self):
        self.register(password="short", confirm_password="short")
        self.assertEqual(User.query.count(), 0)

    def test_mismatched_confirmation_rejected(self):
        self.register(confirm_password="something-else-entirely")
        self.assertEqual(User.query.count(), 0)


class LoginTests(AuthTestCase):
    def test_login_success_opens_user_page(self):
        self.add_user()
        resp = self.login()
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp.headers["Location"].endswith("/user"))
        self.assertEqual(self.client.get("/user").status_code, 200)

    def test_session_cookie_flags(self):
        self.add_user()
        resp = self.login()
        cookies = resp.headers.getlist("Set-Cookie")
        session_cookie = next(c for c in cookies if c.startswith("session="))
        self.assertIn("HttpOnly", session_cookie)
        self.assertIn("SameSite=Lax", session_cookie)
        self.assertIn("Expires=", session_cookie)  # permanent => 30-minute timeout applies

    def test_wrong_password_and_unknown_user_look_identical(self):
        self.add_user()
        wrong = self.login(password="not-the-password")
        unknown = self.login(username="nobody")
        for resp in (wrong, unknown):
            self.assertEqual(resp.status_code, 401)
            self.assertIn(b"Invalid username or password", resp.data)
        self.assertEqual(self.client.get("/user").status_code, 302)  # still logged out

    def test_username_lookup_ignores_case(self):
        self.add_user()
        self.assertEqual(self.login(username="ALICE").status_code, 302)

    def test_lockout_after_repeated_failures(self):
        self.add_user()
        for _ in range(MAX_FAILED_ATTEMPTS):
            self.assertEqual(self.login(password="wrong").status_code, 401)
        self.assertTrue(self.fresh_user().is_locked())
        # Correct password is refused while locked.
        self.assertEqual(self.login().status_code, 401)
        self.assertEqual(self.client.get("/user").status_code, 302)

    def test_failed_attempts_reset_on_success(self):
        self.add_user()
        for _ in range(MAX_FAILED_ATTEMPTS - 1):
            self.login(password="wrong")
        self.assertEqual(self.login().status_code, 302)
        self.assertEqual(self.fresh_user().failed_attempts, 0)

    def test_safe_next_is_followed(self):
        self.add_user(username="boss", role="admin")
        resp = self.login(username="boss", url="/login?next=/admin")
        self.assertTrue(resp.headers["Location"].endswith("/admin"))

    def test_open_redirect_is_blocked(self):
        self.add_user()
        for evil in ("https://evil.example", "//evil.example", "/\\evil.example", "javascript:alert(1)"):
            self.client.post("/logout")
            resp = self.login(url="/login?next=" + evil)
            self.assertEqual(resp.status_code, 302)
            self.assertTrue(resp.headers["Location"].endswith("/user"), evil)
            self.client.post("/logout")

    def test_logged_in_user_is_redirected_away_from_login(self):
        self.add_user()
        self.login()
        resp = self.client.get("/login")
        self.assertEqual(resp.status_code, 302)


class AccessControlTests(AuthTestCase):
    def test_anonymous_is_redirected_to_login(self):
        for path in ("/user", "/admin"):
            resp = self.client.get(path)
            self.assertEqual(resp.status_code, 302, path)
            self.assertIn("/login", resp.headers["Location"])

    def test_regular_user_gets_403_on_admin(self):
        self.add_user()
        self.login()
        self.assertEqual(self.client.get("/admin").status_code, 403)

    def test_admin_can_open_admin_page(self):
        self.add_user(username="boss", role="admin")
        self.login(username="boss")
        self.assertEqual(self.client.get("/admin").status_code, 200)

    def test_logout_requires_post(self):
        self.add_user()
        self.login()
        self.assertEqual(self.client.get("/logout").status_code, 405)

    def test_logout_ends_session(self):
        self.add_user()
        self.login()
        resp = self.client.post("/logout")
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(self.client.get("/user").status_code, 302)

    def test_logout_when_anonymous_redirects_to_login(self):
        resp = self.client.post("/logout")
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login", resp.headers["Location"])


class CsrfTests(AuthTestCase):
    config_class = CsrfConfig

    def test_login_without_token_is_rejected(self):
        self.add_user()
        self.assertEqual(self.login().status_code, 400)

    def test_register_without_token_is_rejected(self):
        self.assertEqual(self.register().status_code, 400)
        self.assertEqual(User.query.count(), 0)

    def test_login_page_contains_csrf_token(self):
        resp = self.client.get("/login")
        self.assertIn(b'name="csrf_token"', resp.data)


if __name__ == "__main__":
    unittest.main()
"""MFA tests: encryption at rest, setup, and the two-step login.

Run from the project root with:

    python -m unittest discover -s tests -v

They use an in-memory SQLite database, so PostgreSQL is not required.
The FERNET_KEY below is for tests only.
"""
import os
import sys
import time
import unittest

# Environment must be set BEFORE config.py is imported (it reads it at import time).
os.environ["SECRET_KEY"] = "test-secret-key-not-for-production"
os.environ["FERNET_KEY"] = "gNPTvyQR0svE0vvqk9ik8eVxEzEKWztSQCdI7cuyZQU="  # tests only
os.environ["DATABASE_URL"] = "sqlite://"
os.environ["APP_ENV"] = "development"

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import pyotp  # noqa: E402

from app import create_app, db  # noqa: E402
from app.crypto import decrypt_text, encrypt_text  # noqa: E402
from app.models import MAX_FAILED_ATTEMPTS, User  # noqa: E402
from config import Config  # noqa: E402

PASSWORD = "correct-horse-battery"


class TestConfig(Config):
    TESTING = True
    WTF_CSRF_ENABLED = False


class MfaTestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app(TestConfig)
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
    def add_user(self, username="alice", role="user"):
        user = User(username=username, email=f"{username}@example.com", role=role)
        user.set_password(PASSWORD)
        db.session.add(user)
        db.session.commit()
        return user

    def enroll(self, user):
        """Turn MFA on for a user and return their plaintext secret."""
        secret = pyotp.random_base32()
        user.mfa_secret = encrypt_text(secret)
        user.mfa_enabled = True
        db.session.commit()
        return secret

    def login(self, username="alice", url="/login"):
        return self.client.post(url, data={"username": username, "password": PASSWORD})

    def post_code(self, code):
        return self.client.post("/mfa/verify", data={"code": code})

    def fresh_user(self, username="alice"):
        db.session.expire_all()
        return User.query.filter_by(username=username).one()

    @staticmethod
    def wrong_code(secret):
        totp = pyotp.TOTP(secret)
        now = time.time()
        valid = {totp.at(now + offset) for offset in (-30, 0, 30)}
        return next(f"{n:06d}" for n in range(1_000_000) if f"{n:06d}" not in valid)


class EncryptionTests(MfaTestCase):
    def test_round_trip(self):
        token = encrypt_text("JBSWY3DPEHPK3PXP")
        self.assertNotIn("JBSWY3DPEHPK3PXP", token)
        self.assertEqual(decrypt_text(token), "JBSWY3DPEHPK3PXP")

    def test_each_encryption_differs(self):
        self.assertNotEqual(encrypt_text("same"), encrypt_text("same"))

    def test_tampered_or_empty_token_returns_none(self):
        token = encrypt_text("secret")
        self.assertIsNone(decrypt_text(token[:-4] + "AAAA"))
        self.assertIsNone(decrypt_text("not-a-token"))
        self.assertIsNone(decrypt_text(""))
        self.assertIsNone(decrypt_text(None))

    def test_secret_is_stored_encrypted(self):
        user = self.add_user()
        secret = self.enroll(user)
        stored = self.fresh_user().mfa_secret
        self.assertNotEqual(stored, secret)
        self.assertNotIn(secret, stored)
        self.assertEqual(decrypt_text(stored), secret)


class SetupTests(MfaTestCase):
    def test_setup_requires_login(self):
        resp = self.client.get("/mfa/setup")
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login", resp.headers["Location"])

    def test_setup_page_creates_encrypted_pending_secret(self):
        self.add_user()
        self.login()
        resp = self.client.get("/mfa/setup")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("no-store", resp.headers["Cache-Control"])
        user = self.fresh_user()
        self.assertFalse(user.mfa_enabled)  # not on until a code is confirmed
        secret = decrypt_text(user.mfa_secret)
        self.assertEqual(len(secret), 32)
        self.assertNotIn(secret, user.mfa_secret)
        spaced = " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))
        self.assertIn(spaced.encode(), resp.data)

    def test_refresh_keeps_same_secret(self):
        self.add_user()
        self.login()
        self.client.get("/mfa/setup")
        first = self.fresh_user().mfa_secret
        self.client.get("/mfa/setup")
        self.assertEqual(self.fresh_user().mfa_secret, first)

    def test_correct_code_enables_mfa(self):
        self.add_user()
        self.login()
        self.client.get("/mfa/setup")
        secret = decrypt_text(self.fresh_user().mfa_secret)
        resp = self.client.post("/mfa/setup", data={"code": pyotp.TOTP(secret).now()})
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(self.fresh_user().mfa_enabled)

    def test_wrong_code_does_not_enable_mfa(self):
        self.add_user()
        self.login()
        self.client.get("/mfa/setup")
        secret = decrypt_text(self.fresh_user().mfa_secret)
        resp = self.client.post("/mfa/setup", data={"code": self.wrong_code(secret)})
        self.assertEqual(resp.status_code, 400)
        self.assertFalse(self.fresh_user().mfa_enabled)

    def test_setup_redirects_when_already_enabled(self):
        user = self.add_user()
        self.enroll(user)
        # log in through the full two-step flow
        secret = decrypt_text(self.fresh_user().mfa_secret)
        self.login()
        self.post_code(pyotp.TOTP(secret).now())
        resp = self.client.get("/mfa/setup")
        self.assertEqual(resp.status_code, 302)


class LoginWithMfaTests(MfaTestCase):
    def test_password_alone_does_not_log_in(self):
        user = self.add_user()
        self.enroll(user)
        resp = self.login()
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp.headers["Location"].endswith("/mfa/verify"))
        # Still not logged in: protected pages bounce to the login page.
        self.assertEqual(self.client.get("/user").status_code, 302)

    def test_correct_code_completes_login(self):
        user = self.add_user()
        secret = self.enroll(user)
        self.login()
        resp = self.post_code(pyotp.TOTP(secret).now())
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp.headers["Location"].endswith("/user"))
        self.assertEqual(self.client.get("/user").status_code, 200)

    def test_code_with_spaces_is_accepted_by_helper(self):
        from app.mfa import verify_code
        secret = pyotp.random_base32()
        code = pyotp.TOTP(secret).now()
        self.assertTrue(verify_code(secret, f" {code[:3]} {code[3:]} "))

    def test_wrong_code_is_rejected(self):
        user = self.add_user()
        secret = self.enroll(user)
        self.login()
        resp = self.post_code(self.wrong_code(secret))
        self.assertEqual(resp.status_code, 401)
        self.assertEqual(self.client.get("/user").status_code, 302)

    def test_repeated_wrong_codes_lock_the_account(self):
        user = self.add_user()
        secret = self.enroll(user)
        self.login()
        bad = self.wrong_code(secret)
        for _ in range(MAX_FAILED_ATTEMPTS - 1):
            self.assertEqual(self.post_code(bad).status_code, 401)
        resp = self.post_code(bad)  # the fifth failure locks the account
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login", resp.headers["Location"])
        self.assertTrue(self.fresh_user().is_locked())
        # Even the right password + right code is refused while locked.
        self.login()
        self.assertEqual(self.client.get("/user").status_code, 302)

    def test_verify_without_pending_login_redirects_to_login(self):
        for method in (self.client.get, self.client.post):
            resp = method("/mfa/verify")
            self.assertEqual(resp.status_code, 302)
            self.assertIn("/login", resp.headers["Location"])

    def test_pending_login_expires(self):
        user = self.add_user()
        secret = self.enroll(user)
        self.login()
        with self.client.session_transaction() as sess:
            sess["mfa_issued_at"] = int(time.time()) - 10_000
        resp = self.post_code(pyotp.TOTP(secret).now())
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login", resp.headers["Location"])
        self.assertEqual(self.client.get("/user").status_code, 302)

    def test_safe_next_survives_the_mfa_step(self):
        user = self.add_user(username="boss", role="admin")
        secret = self.enroll(user)
        self.login(username="boss", url="/login?next=/admin")
        resp = self.post_code(pyotp.TOTP(secret).now())
        self.assertTrue(resp.headers["Location"].endswith("/admin"))

    def test_unsafe_next_is_dropped(self):
        user = self.add_user()
        secret = self.enroll(user)
        self.login(url="/login?next=https://evil.example")
        resp = self.post_code(pyotp.TOTP(secret).now())
        self.assertTrue(resp.headers["Location"].endswith("/user"))

    def test_user_without_mfa_still_logs_in_directly(self):
        self.add_user()
        resp = self.login()
        self.assertTrue(resp.headers["Location"].endswith("/user"))

    def test_verify_page_redirects_logged_in_user(self):
        self.add_user()
        self.login()
        self.assertEqual(self.client.get("/mfa/verify").status_code, 302)


if __name__ == "__main__":
    unittest.main()
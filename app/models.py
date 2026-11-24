from datetime import datetime, timedelta, timezone

from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash

from . import db, login_manager

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15

def utcnow():

    return datetime.now(timezone.utc).replace(tzinfo=None)

class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)

    # Role-based access control: "user" or "admin"
    role = db.Column(db.String(20), nullable=False, default="user")

    # Multi-factor authentication (PyOTP)
    mfa_secret = db.Column(db.String(255), nullable=True)
    mfa_enabled = db.Column(db.Boolean, nullable=False, default=False)

    # Brute force protection (hand-built lockout)
    failed_attempts = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime, nullable=True)

    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    # passwords
    def set_password(self, password):
        self.password_hash = generate_password_hash(password, method="scrypt")

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    # roles
    def has_role(self, role):
        return self.role == role

    # lockout
    def is_locked(self):
        return self.locked_until is not None and self.locked_until > utcnow()

    def register_failed_attempt(self):
        self.failed_attempts = (self.failed_attempts or 0) + 1
        if self.failed_attempts >= MAX_FAILED_ATTEMPTS:
            self.locked_until = utcnow() + timedelta(minutes=LOCKOUT_MINUTES)
            self.failed_attempts = 0
        db.session.commit()

    def reset_failed_attempts(self):
        self.failed_attempts = 0
        self.locked_until = None
        db.session.commit()

    def __repr__(self):
        return f"<User {self.username} ({self.role})>"

@login_manager.user_loader
def load_user(user_id):
    try:
        return db.session.get(User, int(user_id))
    except (TypeError, ValueError):
        return None
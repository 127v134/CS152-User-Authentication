"""Two-factor authentication (Time-based one-time password Google Authenticator) set up and login check."""
import time

import pyotp
from flask import Blueprint, flash, make_response, redirect, render_template, session, url_for, request
from flask_login import current_user, login_required, login_user

from forms import MFAVerifyForm # same import path as auth.py

from . import db
from .crypto import decrypt_text, encrypt_text
from .models import User
from .utils import LOGIN_ERROR, is_safe_redirect

mfa_bp = Blueprint("mfa", __name__)

# User has limited time to enter the code after a correct password
PENDING_SECONDS = 300

# helpers
def _clean_code(code):
    return (code or "").replace(" ", "").strip()


def verify_code(secret, code):
    """Check a 6-digit TOTP code. valid_window=1 tolerates 30 s of clock drift"""
    return bool(pyotp.TOTP(secret).verify(_clean_code(code), valid_window=1))


"""Pages that show a secret must not be cached by the browser"""
def _no_store(html, status=200):
    response = make_response(html, status)
    response.headers["Cache-Control"] = "no-store"
    return response

"""Not-yet confirmed secret for this user -> created (encrypted) on first use
Reused on page refresh so the key typed into authenticator app works until user confirms it"""
def _pending_secret(user):
    secret = decrypt_text(user.mfa_secret)
    if secret:
        return secret
    secret = pyotp.random_base32()
    user.mfa_secret = encrypt_text(secret)
    user.mfa_enabled = False
    db.session.commit()
    return secret

def _format_secret(secret):
    return " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))

"""Called by the login route when password is correct --> MFA is enabled
User is not logged in yet: session only remembers who is being challenged for a limited time window"""
def begin_challenge(user, next_url=None):
    session.clear()
    session["mfa_user_id"] = user.id
    session["mfa_issued_at"] = int(time.time())
    if is_safe_redirect(next_url):
        session["mfa_next"] = next_url
    return redirect(url_for("mfa.verify"))


def _pending_user():
    user_id = session.get("mfa_user_id")
    issued_at = session.get("mfa_issued_at")
    if not user_id or not issued_at:
        return None
    if time.time() - issued_at > PENDING_SECONDS:
        session.clear()
        return None
    user = db.session.get(User, user_id)
    if user is None or not user.mfa_enabled or not user.mfa_secret:
        session.clear()
        return None
    return user


# routes
@mfa_bp.route("/mfa/setup", methods=["GET", "POST"])
@login_required
def setup():
    if current_user.mfa_enabled:
        flash("Two-factor authentication is already enabled.", "success")
        return redirect(url_for("main.user"))

    secret = _pending_secret(current_user)
    form = MFAVerifyForm()
    status = 200
    
    if form.validate_on_submit():
        if verify_code(secret, form.code.data):
            current_user.mfa_enabled = True
            db.session.commit()
            flash("Two-factor authentication is now enabled.", "success")
            return redirect(url_for("main.user"))
        
        flash("Invalid. Check your authenticator app and try again", "error")
        status = 400
    elif request.method == "POST":
        status = 400    

    return _no_store(render_template("mfa_setup.html", form=form, secret=_format_secret(secret)), status=status,)

@mfa_bp.route("/mfa/verify", methods=["GET", "POST"])
def verify():
    if current_user.is_authenticated:
        return redirect(url_for("main.user"))

    user = _pending_user()
    if user is None:
        flash("Your login session has expired. Please log in and try again.", "error")
        return redirect(url_for("auth.login"))

    form = MFAVerifyForm()
    if form.validate_on_submit():
        if user.is_locked():
            session.clear()
            flash(LOGIN_ERROR, "error")
            return redirect(url_for("auth.login"))

        secret = decrypt_text(user.mfa_secret)
        if secret and verify_code(secret, form.code.data):
            next_url = session.get("mfa_next")
            user.reset_failed_attempts()
            session.clear()     # new session at the moment of login
            session.permanent = True
            login_user(user)
            if is_safe_redirect(next_url):
                return redirect(next_url)
            return redirect(url_for("main.user"))

        # Both incorrect code and password attempts count towards the same lockout feature
        user.register_failed_attempt()
        if user.is_locked():
            session.clear()
            flash(LOGIN_ERROR, "error")
            return redirect(url_for("auth.login"))
        flash("Invalid code. Try again.", "error")
        return render_template("mfa_verify.html", form=form), 401

    return render_template("mfa_verify.html", form=form)
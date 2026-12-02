"""Authentication routes: register, login, logout."""
from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash

from forms import LoginForm, RegistrationForm # same import path __init__.py used before

from . import db
from .models import User
from .utils import LOGIN_ERROR, is_safe_redirect
from .mfa import begin_challenge

auth_bp = Blueprint("auth", __name__)

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128 # scrypt cost increases if input is larger so we cap it

# One message for each failure to prevent attackers from figuring a wrong password from an unknown username from a locked account
LOGIN_ERROR = "Invalid username or password, or the account is temporarily locked."

# Check if username doesn't exists so 'unknown users' takes about as long as 'wrong password'
_DUMMY_HASH = generate_password_hash("dummy-password-for-timing", method="scrypt")


def _identity_taken(username, email):
    statement = db.select(User.id).where(
        (db.func.lower(User.username) == username.lower()) | (User.email == email)
    )
    return db.session.execute(statement).first() is not None

def _login_failed(form):
    flash(LOGIN_ERROR, "error")
    return render_template("login.html", form=form), 401


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("main.user"))

    form = RegistrationForm()
    if form.validate_on_submit():
        username = form.username.data.strip()
        email = form.email.data.strip().lower()
        password = form.password.data

        if not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
            flash(f"Password must be {MIN_PASSWORD_LENGTH}-{MAX_PASSWORD_LENGTH} characters long.","error")
        elif _identity_taken(username, email):
            flash("That username or email is already taken.", "error")
        else:
            # Role is always set here, never taken from the form
            user = User(username=username, email=email, role="user")
            user.set_password(password)
            db.session.add(user)
            try:
                db.session.commit()
            except IntegrityError: # 2 signs ups raced past the check above
                db.session.rollback()
                flash("That username or email is already taken.", "error")
            else:
                flash("Account created. You can log in using that created account.", "success")
                return redirect(url_for("auth.login"))

    return render_template("register.html", form=form)

@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("main.user"))

    form = LoginForm()
    if form.validate_on_submit():
        username = form.username.data.strip()
        password = form.password.data

        statement = db.select(User).where(db.func.lower(User.username) == username.lower())
        user = db.session.execute(statement).scalars().first()

        if user is None:
            check_password_hash(_DUMMY_HASH, password)  # equalize timing
            return _login_failed(form)

        if user.is_locked():
            # Don't even check the password or count any more attempts while account is locked
            return _login_failed(form)

        if not user.check_password(password):
            user.register_failed_attempt()  # locks the account after 5 failures
            return _login_failed(form)

        if user.mfa_enabled:
            # Password is correct, but user is not logged in until authenticator code is verified
            # Failed attempt counts are not reset so guessing codes hits the same lockout
            return begin_challenge(user, request.args.get("next"))

        user.reset_failed_attempts()
        session.clear()     # new session on login prevents session fixation
        session.permanent = True    # applies the 30 minute PERMANENT_SESSION_LIFETIME 
        login_user(user)

        next_url = request.args.get("next")
        if is_safe_redirect(next_url):
            return redirect(next_url)
        return redirect(url_for("main.user"))

    return render_template("login.html", form=form)


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    logout_user()
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("main.index"))

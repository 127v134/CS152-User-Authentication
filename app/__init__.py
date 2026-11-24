from flask import Flask
from flask_login import LoginManager
from flask_sqlalchemy import SQLAlchemy
from flask_talisman import Talisman
from flask_wtf.csrf import CSRFProtect
from sqlalchemy.exc import OperationalError

from config import Config

db = SQLAlchemy()
login_manager = LoginManager()
csrf = CSRFProtect()
talisman = Talisman()

login_manager.login_view = "auth.login" # where @login_required sends anonymous users
login_manager.session_protection = "strong"

def create_app(config_class=Config):
    app = Flask(__name__)
    app.config.from_object(config_class)

    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)

    # Security headers & Content Security Policy.
    # HTTPS is forced only in production, local host keeps working in development
    # Inline <script>/<style> blocked intentionally: put CSS/JS in app/static/
    csp = {
        "default-src": "'self'",
        "script-src": "'self'",
        "style-src": "'self'",
        "img-src": "'self' data:",
        "object-src": "'none'",
        "base-uri": "'self'",
        "form-action": "'self'",
        "frame-ancestors": "'none'",
    }

    talisman.init_app(
        app,
        force_https=app.config["APP_ENV"] == "production",
        content_security_policy=csp,
        session_cookie_secure=app.config["SESSION_COOKIE_SECURE"],
    )

    from . import models # noqa: F401 (registers User model & user_loader)

    # Blueprints get registered here as they are built
    # e.g.: from .auth import auth_bp
    #   	app.register_blueprint(auth_bp)

    @app.route("/")
    def index():
        return "Secure Flask App is running."

    with app.app_context():
        try:
            db.create_all()
        except OperationalError as exc:
            raise RuntimeError(
                "Failed to connect to database. Check that PostgreSQL is running and that DATABASE_URL in .env has the correct user, password, and database name."
            ) from exc

    return app
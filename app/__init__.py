from flask import Flask, render_template, request, redirect, url_for
from flask_login import LoginManager
from flask_sqlalchemy import SQLAlchemy
from flask_talisman import Talisman
from flask_wtf.csrf import CSRFProtect
from sqlalchemy.exc import OperationalError

from config import Config
from forms import LoginForm, RegistrationForm  # WTForms for login and register

db = SQLAlchemy()
login_manager = LoginManager()
csrf = CSRFProtect()
talisman = Talisman()

login_manager.login_view = "auth.login" # where @login_required sends anonymous users
login_manager.session_protection = "strong"


def create_app(config_class=Config):
    app = Flask(__name__, template_folder='templates')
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

    #routes
    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route('/login', methods=['GET', 'POST'])
    def login():
        form = LoginForm()
        if form.validate_on_submit():
            username = form.username.data
            password = form.password.data
            """user = User.query.filter_by(username=username).first()

            if user and check_password_hash(user.password, password):
                login_user(user)
                return redirect(url_for("index"))
            else:
                redirect(url_for("index"))"""
        return render_template("login.html", form=form)

    @app.route('/register', methods=['GET', 'POST'])
    def register():
        form = RegistrationForm()
        if form.validate_on_submit():
            email = form.email.data
            username = form.username.data
            password = form.password.data
            """hashed_password = generate_password_hash(password)
            new_user = User(username=username, hashed_password=hashed_password, email=email, role='User')
            db.session.add(new_user)
            db.session.commit()"""
        
        return render_template("register.html", form=form)

    @app.route('/user', methods=['GET', 'POST'])
    def user():
        return render_template("userPage.html")

    @app.route('/admin', methods=['GET', 'POST'])
    def admin():
        return render_template("adminPage.html")


    with app.app_context():
        try:
            db.create_all()
        except OperationalError as exc:
            raise RuntimeError(
                "Failed to connect to database. Check that PostgreSQL is running and that DATABASE_URL in .env has the correct user, password, and database name."
            ) from exc

    return app
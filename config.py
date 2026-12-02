import os
from datetime import timedelta

from cryptography.fernet import Fernet
from dotenv import load_dotenv

# Reads hidden .env file so secrets never live in the source code
load_dotenv()


def _require(name):
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(
            f"Missing required environment variable {name}. "
            "Create a .env file in the project root (see .env.example)."
        )
    return value


def _validated_fernet_key(value):
    """Fail at startup (not at first MFA setup) if the key is malformed."""
    try:
        Fernet(value.encode())
    except (ValueError, TypeError) as exc:
        raise RuntimeError(
            "FERNET_KEY is not a valid Fernet key. Generate one with: "
            'python -c "from cryptography.fernet import Fernet; '
            'print(Fernet.generate_key().decode())"'
        ) from exc
    return value


def _normalize_database_url(url):
    """Make sure SQLAlchemy sees the psycopg2 driver listed in requirements.txt"""

    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://"):]
    if url.startswith("postgresql://"):
        url = "postgresql+psycopg2://" + url[len("postgresql://"):]


# Catch the 'no username' mistake early: the driver would otherwise fall back to Windows
# username and fail with a confusing auth error
    scheme_end = url.find("://")
    if scheme_end != -1:
        credentials = url[scheme_end + 3:].split("@", 1)[0] if "@" in url else ""
        if "@" in url and (not credentials or credentials.startswith(":")):
            raise RuntimeError(
                "DATABASE_URL is missing a username. Expected format: "
                "postgresql+psycopg2://appuser:password@localhost:5432/secureapp"
            )
    return url


class Config:
    APP_ENV = os.environ.get("APP_ENV", "development").lower()

    # Secrets/credentials comes from .env only
    SECRET_KEY = _require("SECRET_KEY")
    SQLALCHEMY_DATABASE_URI = _normalize_database_url(_require("DATABASE_URL"))
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Encrypts MFA secrets in the database (data at rest). Losing or changing this key makes
    # every stored MFA secret unreadable
    FERNET_KEY = _validated_fernet_key(_require("FERNET_KEY"))

    # Secure session cookie settings
    SESSION_COOKIE_HTTPONLY = True				# cookie can't be read by JavaScript
    SESSION_COOKIE_SAMESITE = "Lax"				# helps block cross-site requests
    SESSION_COOKIE_SECURE = APP_ENV == "production"		# HTTPS only in production
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SECURE = APP_ENV == "production"	
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)	# session timeout

    # CSRF token set to expire after 1 hour
    WTF_CSRF_TIME_LIMIT = 3600
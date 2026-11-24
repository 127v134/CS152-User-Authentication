import os
from datetime import timedelta

from dotenv import load_dotenv

# Reads hidden .env file so secrets never live in source code
load_dotenv()

def _require(name):
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(
            f"Missing required environment variable {name}. "
            "Create a .env file in the project root (see .env.example)."
        )
    return value

def _normalize_database_url(url):

    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://"):]
    if url.startswith("postgresql://"):
        url = "postgresql+psycopg2://" + url[len("postgresql://"):]

    # Check for 'no username'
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

    # Secrets / credentials come from .env only
    SECRET_KEY = _require("SECRET_KEY")
    SQLALCHEMY_DATABASE_URI = _normalize_database_url(_require("DATABASE_URL"))
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Secure session cookie settings
    SESSION_COOKIE_HTTPONLY = True		# JS can't read cookie
    SESSION_COOKIE_SAMESITE = "Lax"		# helps block cross-site requests 
    SESSION_COOKIE_SECURE = APP_ENV == "production"	# HTTPS only in production

    REMEMBER_COOKIE_SAMESITE = "Lax"
    REMEMBER_COOKIE_SECURE = APP_ENV == "production"
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)  # session timeout

    # CSRF tokens only last for one hour
    WTF_CSRF_TIME_LIMIT = 3600
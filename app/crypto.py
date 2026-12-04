"""Encryption of sensitive values stored in the database (Fernet = AES-12-CBC  + HMAC)."""
from cryptography.fernet import Fernet, InvalidToken
from flask import current_app


def _fernet():
    return Fernet(current_app.config["FERNET_KEY"].encode())


"""Encrypt a string --> returns ASCII token that's safe to store in a text column."""
def encrypt_text(plaintext):
    return _fernet().encrypt(plaintext.encode("utf-8")).decode("ascii")


""" Decrypt token from encrypt_text()
None is returned if token is tampered with, made with a different key, or empty."""
def decrypt_text(token):
    if not token:
        return None
    try:
        return _fernet().decrypt(token.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, UnicodeError):
        return None
    
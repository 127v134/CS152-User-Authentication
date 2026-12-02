from urllib.parse import urlsplit

# One message for every login failure, so attacker can't tell a wrong password from 
# unknown username from a locked account
LOGIN_ERROR = "Invalid username or password, or the account is temporarily locked."


def is_safe_redirect(target):
    """True only for a same-site relative path such as '/admin'.
    
    Used for ?next= parameter after login so a crafted link can't send
    someone to another website ("open redirect").
    """
    if not target or not isinstance(target, str):
        return False
    if "\\" in target or any(ord(ch) < 32 for ch in target):
        return False
    if not target.startswith("/") or target.startswith("//"):
        return False
    parts = urlsplit(target)
    return not parts.scheme and not parts.netloc
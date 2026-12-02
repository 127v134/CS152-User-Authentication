from functools import wraps

from flask import abort, current_app
from flask_login import current_user


def role_required(*roles):
    """
    Only logged in users whose role is in 'roles' is allowed.
    Visitors who are not logged in are sent to login page
    Logged in users with a wrong role get 403 Forbidden Error

        @main_bp.route("/admin")
        @role_required("admin")
        def admin(): ...

    """

    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not current_user.is_authenticated:
                return current_app.login_manager.unauthorized()
            if current_user.role not in roles:
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorator
"""Index, user, and admin pages"""
from flask import Blueprint, render_template
from flask_login import login_required

from .decorators import role_required

main_bp = Blueprint("main", __name__)

@main_bp.route("/")
def index():
    return render_template("index.html")

@main_bp.route("/user")
@login_required
def user():
    return render_template("userPage.html")

@main_bp.route("/admin")
@role_required("admin")
def admin():
    return render_template("adminPage.html")
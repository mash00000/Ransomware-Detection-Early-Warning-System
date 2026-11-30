from urllib.parse import urlparse
from flask import Blueprint, current_app, flash, redirect, render_template, request, session, url_for
from app import validate_csrf_token
from app.services.auth import is_authenticated, login_required, verify_login_credentials

views_bp = Blueprint("views", __name__)


def _is_safe_next_url(target: str) -> bool:
    if not target:
        return False
    parsed = urlparse(target)
    return not parsed.scheme and not parsed.netloc and target.startswith("/") and not target.startswith("//")


@views_bp.route("/login", methods=["GET", "POST"])
def login():
    if is_authenticated():
        return redirect(url_for("views.dashboard"))

    error = None
    if request.method == "POST":
        if current_app.config.get("WTF_CSRF_ENABLED", True):
            tok = request.form.get("csrf_token", "")
            if not validate_csrf_token(tok, current_app.config["SECRET_KEY"]):
                return render_template("login.html", active_page="login", error="Invalid or expired security token. Please try again."), 403

        username = request.form.get("username", "")
        password = request.form.get("password", "")
        expected_user = current_app.config.get("ADMIN_USERNAME", "admin")

        if verify_login_credentials(username, password, current_app.instance_path, expected_user):
            session["rd_authenticated"] = True
            session["rd_username"] = expected_user
            next_url = request.args.get("next") or request.form.get("next") or ""
            if _is_safe_next_url(next_url):
                return redirect(next_url)
            return redirect(url_for("views.dashboard"))
        else:
            error = "Invalid username or password."

    return render_template("login.html", active_page="login", error=error, next_url=request.args.get("next", ""))


@views_bp.route("/logout", methods=["POST"])
def logout():
    if current_app.config.get("WTF_CSRF_ENABLED", True):
        tok = request.form.get("csrf_token", "")
        if not validate_csrf_token(tok, current_app.config["SECRET_KEY"]):
            return redirect(url_for("views.dashboard"))
    session.pop("rd_authenticated", None)
    session.pop("rd_username", None)
    return redirect(url_for("views.login"))


@views_bp.route("/")
@login_required
def dashboard():
    return render_template("dashboard.html", active_page="dashboard")


@views_bp.route("/events")
@login_required
def events():
    return render_template("events.html", active_page="events")


@views_bp.route("/alerts")
@login_required
def alerts():
    return render_template("alerts.html", active_page="alerts")


@views_bp.route("/sessions")
@login_required
def sessions():
    return render_template("sessions.html", active_page="sessions")


@views_bp.route("/report")
@login_required
def report():
    return render_template("report.html", active_page="report")


@views_bp.route("/about")
def about():
    return render_template("about.html", active_page="about")

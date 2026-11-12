from flask import Blueprint, render_template

views_bp = Blueprint("views", __name__)

@views_bp.route("/")
def dashboard():
    return render_template("dashboard.html", active_page="dashboard")

@views_bp.route("/events")
def events():
    return render_template("events.html", active_page="events")

@views_bp.route("/alerts")
def alerts():
    return render_template("alerts.html", active_page="alerts")

@views_bp.route("/sessions")
def sessions():
    return render_template("sessions.html", active_page="sessions")

@views_bp.route("/about")
def about():
    return render_template("about.html", active_page="about")

from flask import Flask, render_template, request, jsonify, redirect, url_for, session, flash, Response
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from datetime import datetime, timedelta
from database import init_db, create_user, get_user_by_email, record_login, get_dashboard_data, get_recent_logins, get_user_history, export_logins
from risk_engine import calculate_risk
import csv, io, os, re

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-secret-key-for-production")
init_db()

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

@app.route("/")
def index():
    return redirect(url_for("dashboard") if session.get("user_id") else url_for("login"))

@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        name = request.form.get("name","").strip()
        email = request.form.get("email","").strip().lower()
        password = request.form.get("password","")
        if not name or not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            flash("Enter a valid name and email address.", "error")
        elif len(password) < 8:
            flash("Password must contain at least 8 characters.", "error")
        elif get_user_by_email(email):
            flash("An account with this email already exists.", "error")
        else:
            uid = create_user(name, email, generate_password_hash(password))
            session.update(user_id=uid, user_name=name, user_email=email)
            return redirect(url_for("dashboard"))
    return render_template("auth.html", mode="signup")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email","").strip().lower()
        password = request.form.get("password","")
        user = get_user_by_email(email)
        if user and check_password_hash(user["password"], password):
            session.update(user_id=user["id"], user_name=user["name"], user_email=user["email"])
            return redirect(url_for("dashboard"))
        flash("Invalid email or password.", "error")
    return render_template("auth.html", mode="login")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/dashboard")
@login_required
def dashboard():
    stats = get_dashboard_data(session["user_id"])
    recent = get_recent_logins(session["user_id"], 8)
    return render_template("dashboard.html", stats=stats, recent=recent)

@app.route("/history")
@login_required
def history():
    rows = get_recent_logins(session["user_id"], 200)
    return render_template("history.html", rows=rows)

@app.route("/analyze", methods=["POST"])
@login_required
def analyze():
    data = request.get_json(silent=True) if request.is_json else request.form
    email = (data.get("email") or session["user_email"]).strip().lower()
    # Restrict analysis to the signed-in account, avoiding cross-user history access.
    if email != session["user_email"]:
        return jsonify(success=False, error="You can analyze login activity only for your signed-in account."), 403
    ip = (data.get("ip_address") or "127.0.0.1").strip()
    device = (data.get("device") or "Windows Laptop").strip()
    browser = (data.get("browser") or "Chrome").strip()
    os_name = (data.get("operating_system") or data.get("os") or "Windows 11").strip()
    city = (data.get("city") or "Chennai").strip()
    country = (data.get("country") or "India").strip()
    success = int(data.get("success", 1))
    history = get_user_history(session["user_id"])
    current = {"ip_address": ip, "device": device, "browser": browser, "operating_system": os_name, "city": city, "country": country, "success": success}
    risk = calculate_risk(current, history)
    record_login(session["user_id"], current, risk)
    if request.is_json:
        return jsonify(success=True, risk=risk, login=current)
    flash(f"Login analyzed: {risk['level']} risk ({risk['score']}/100).", "success")
    return redirect(url_for("dashboard"))

@app.route("/api/activity", methods=["POST"])
@login_required
def extension_activity():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or session["user_email"]).strip().lower()
    if email != session["user_email"]:
        return jsonify(success=False, error="Account mismatch."), 403
    current = {
        "ip_address": (data.get("ip_address") or request.remote_addr or "127.0.0.1").strip(),
        "device": (data.get("device") or "Browser device").strip(),
        "browser": (data.get("browser") or "Unknown browser").strip(),
        "operating_system": (data.get("operating_system") or data.get("os") or "Unknown OS").strip(),
        "city": (data.get("city") or "Unknown").strip(),
        "country": (data.get("country") or "Unknown").strip(),
        "success": int(data.get("success", 1))
    }
    risk = calculate_risk(current, get_user_history(session["user_id"]))
    record_login(session["user_id"], current, risk)
    return jsonify(success=True, risk=risk, login=current)

@app.route("/export.csv")
@login_required
def export_csv():
    rows = export_logins(session["user_id"])
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Login time","IP address","Location","Device","Browser","Operating system","Status","Risk score","Risk level","Reasons"])
    for r in rows:
        writer.writerow([r["login_time"],r["ip_address"],f'{r["city"]}, {r["country"]}',r["device"],r["browser"],r["operating_system"],"Success" if r["success"] else "Failed",r["risk_score"],r["risk_level"],r["reasons"]])
    return Response(output.getvalue(), mimetype="text/csv", headers={"Content-Disposition":"attachment; filename=login-security-report.csv"})

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)

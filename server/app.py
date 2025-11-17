import os
import secrets
import sqlite3
from datetime import datetime, timedelta
from functools import wraps
from pathlib import Path
from typing import Optional

import requests
from flask import (
    Flask,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash


BASE_DIR = Path(__file__).resolve().parent
DATABASE_PATH = BASE_DIR / "app.db"
RESET_TOKEN_EXPIRY_HOURS = 1


def create_app() -> Flask:
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-secret-key")
    app.config["DATABASE"] = str(DATABASE_PATH)

    register_db_hooks(app)
    register_routes(app)
    return app


def register_db_hooks(app: Flask) -> None:
    @app.before_request
    def open_db_connection() -> None:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row

    @app.teardown_request
    def close_db_connection(_: Optional[BaseException]) -> None:
        db = g.pop("db", None)
        if db is not None:
            db.close()

    with app.app_context():
        db = sqlite3.connect(app.config["DATABASE"])
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL
            )
            """
        )
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS password_resets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                token TEXT NOT NULL UNIQUE,
                expires_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
            )
            """
        )
        db.commit()
        db.close()


def login_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return func(*args, **kwargs)

    return wrapper


def register_routes(app: Flask) -> None:
    @app.route("/")
    def index():
        if "user_id" in session:
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            name = request.form.get("name", "").strip()
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")

            if not name or not email or not password:
                flash("All fields are required.", "danger")
            elif len(password) < 6:
                flash("Password must be at least 6 characters long.", "danger")
            else:
                cursor = g.db.execute("SELECT id FROM users WHERE email = ?", (email,))
                if cursor.fetchone():
                    flash("Email already registered. Please log in.", "warning")
                else:
                    password_hash = generate_password_hash(password)
                    g.db.execute(
                        "INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
                        (name, email, password_hash),
                    )
                    g.db.commit()
                    flash("Registration successful. Please log in.", "success")
                    return redirect(url_for("login"))

        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")

            if not email or not password:
                flash("Email and password are required.", "danger")
            else:
                cursor = g.db.execute(
                    "SELECT id, password_hash, name FROM users WHERE email = ?", (email,)
                )
                user = cursor.fetchone()
                if not user or not check_password_hash(user["password_hash"], password):
                    flash("Invalid email or password.", "danger")
                else:
                    session["user_id"] = user["id"]
                    session["user_name"] = user["name"]
                    flash("Login successful.", "success")
                    return redirect(url_for("dashboard"))

        return render_template("login.html")

    @app.route("/logout")
    @login_required
    def logout():
        session.clear()
        flash("You have been logged out.", "info")
        return redirect(url_for("login"))

    @app.route("/forgot-password", methods=["GET", "POST"])
    def forgot_password():
        reset_link = None
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            if not email:
                flash("Please enter the email associated with your account.", "danger")
            else:
                cursor = g.db.execute("SELECT id FROM users WHERE email = ?", (email,))
                user = cursor.fetchone()
                if user:
                    token = secrets.token_urlsafe(32)
                    expires_at = datetime.utcnow() + timedelta(hours=RESET_TOKEN_EXPIRY_HOURS)
                    g.db.execute(
                        "INSERT INTO password_resets (user_id, token, expires_at) VALUES (?, ?, ?)",
                        (user["id"], token, expires_at.isoformat()),
                    )
                    g.db.commit()
                    reset_link = url_for("reset_password", token=token, _external=True)
                flash(
                    "If the email is registered, a password reset link has been generated.",
                    "info",
                )
        return render_template("forgot_password.html", reset_link=reset_link)

    @app.route("/reset-password/<token>", methods=["GET", "POST"])
    def reset_password(token: str):
        cursor = g.db.execute(
            """
            SELECT pr.id, pr.user_id, pr.expires_at, u.email
            FROM password_resets pr
            JOIN users u ON pr.user_id = u.id
            WHERE pr.token = ?
            """,
            (token,),
        )
        reset_entry = cursor.fetchone()

        if not reset_entry:
            flash("Invalid or expired reset link. Please try again.", "danger")
            return redirect(url_for("forgot_password"))

        try:
            expires_at = datetime.fromisoformat(reset_entry["expires_at"])
        except ValueError:
            expires_at = datetime.utcnow()

        if expires_at < datetime.utcnow():
            g.db.execute("DELETE FROM password_resets WHERE id = ?", (reset_entry["id"],))
            g.db.commit()
            flash("This reset link has expired. Please request a new one.", "warning")
            return redirect(url_for("forgot_password"))

        if request.method == "POST":
            password = request.form.get("password", "")
            confirm_password = request.form.get("confirm_password", "")

            if not password or not confirm_password:
                flash("All fields are required.", "danger")
            elif password != confirm_password:
                flash("Passwords do not match.", "danger")
            elif len(password) < 6:
                flash("Password must be at least 6 characters long.", "danger")
            else:
                password_hash = generate_password_hash(password)
                g.db.execute(
                    "UPDATE users SET password_hash = ? WHERE id = ?",
                    (password_hash, reset_entry["user_id"]),
                )
                g.db.execute(
                    "DELETE FROM password_resets WHERE user_id = ?",
                    (reset_entry["user_id"],),
                )
                g.db.commit()
                flash("Your password has been reset. Please log in.", "success")
                return redirect(url_for("login"))

        return render_template("reset_password.html", token=token)

    @app.route("/dashboard", methods=["GET", "POST"])
    @login_required
    def dashboard():
        weather_result = None
        error = None
        location_query = ""

        if request.method == "POST":
            location_query = request.form.get("location", "").strip()
            if not location_query:
                error = "Please enter a location."
            else:
                try:
                    weather_result = fetch_weather(location_query)
                    if not weather_result:
                        error = "Unable to find weather for that location."
                except requests.RequestException:
                    error = "Weather service is currently unavailable. Please try again."

        return render_template(
            "dashboard.html",
            user_name=session.get("user_name"),
            weather=weather_result,
            error=error,
            location=location_query,
        )

    @app.route("/change-password", methods=["GET", "POST"])
    @login_required
    def change_password():
        if request.method == "POST":
            current_password = request.form.get("current_password", "")
            new_password = request.form.get("new_password", "")
            confirm_new_password = request.form.get("confirm_new_password", "")

            if not current_password or not new_password or not confirm_new_password:
                flash("All fields are required.", "danger")
            elif new_password != confirm_new_password:
                flash("New passwords do not match.", "danger")
            elif len(new_password) < 6:
                flash("New password must be at least 6 characters long.", "danger")
            else:
                cursor = g.db.execute(
                    "SELECT password_hash FROM users WHERE id = ?",
                    (session["user_id"],),
                )
                user = cursor.fetchone()
                if not user or not check_password_hash(user["password_hash"], current_password):
                    flash("Current password is incorrect.", "danger")
                else:
                    password_hash = generate_password_hash(new_password)
                    g.db.execute(
                        "UPDATE users SET password_hash = ? WHERE id = ?",
                        (password_hash, session["user_id"]),
                    )
                    g.db.commit()
                    flash("Password updated successfully.", "success")
                    return redirect(url_for("dashboard"))

        return render_template("change_password.html")


def fetch_weather(location: str) -> Optional[dict]:
    geo_response = requests.get(
        "https://geocoding-api.open-meteo.com/v1/search",
        params={"name": location, "count": 1},
        timeout=10,
    )
    geo_response.raise_for_status()
    geo_data = geo_response.json()
    results = geo_data.get("results")
    if not results:
        return None

    latitude = results[0]["latitude"]
    longitude = results[0]["longitude"]
    resolved_name = results[0]["name"]
    country = results[0].get("country", "")

    weather_response = requests.get(
        "https://api.open-meteo.com/v1/forecast",
        params={
            "latitude": latitude,
            "longitude": longitude,
            "current_weather": True,
            "hourly": ["temperature_2m", "relativehumidity_2m", "windspeed_10m"],
        },
        timeout=10,
    )
    weather_response.raise_for_status()
    weather_data = weather_response.json()

    current_weather = weather_data.get("current_weather") or {}
    return {
        "name": resolved_name,
        "country": country,
        "temperature": current_weather.get("temperature"),
        "windspeed": current_weather.get("windspeed"),
        "winddirection": current_weather.get("winddirection"),
        "time": current_weather.get("time"),
    }


app = create_app()


if __name__ == "__main__":
    app.run(debug=True)


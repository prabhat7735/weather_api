import os
import sqlite3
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


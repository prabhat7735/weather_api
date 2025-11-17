# Weather Forecast Application

A simple Flask-based web application where users can register, log in, and fetch live weather information for any location using the Open-Meteo APIs. Authentication is mandatory before accessing the weather search dashboard.

## Features
- User registration with hashed passwords stored in SQLite.
- Secure login and logout managed via signed server-side sessions.
- Authorization guard to ensure only logged-in users can access the forecast dashboard.
- Weather lookup by any city/location name using Open-Meteo geocoding and forecast APIs.

## Tech Stack
- Backend: Flask (Python)
- Database: SQLite (file-based, auto-created)
- Weather Data: [Open-Meteo](https://open-meteo.com) public APIs

## Getting Started

### 1. Create a virtual environment (recommended)
```powershell
cd C:\Users\PRABHAT KUMAR\Downloads\weather_forcaste\server
python -m venv .venv
.venv\Scripts\activate
```

### 2. Install dependencies
```powershell
pip install -r requirements.txt
```

### 3. Run the application
```powershell
flask --app app run
```
The server starts on `http://127.0.0.1:5000/`.

## Usage Flow
1. Open `/register` to create your account.
2. Log in via `/login`.
3. After signing in, you are redirected to `/dashboard`, where you can search weather data by entering any city or location.
4. Use the logout link in the top-right once you are done.

## Configuration
- `SECRET_KEY` can be overridden by setting the environment variable before running Flask:
  ```powershell
  $env:SECRET_KEY = "change-me"
  flask --app app run
  ```

## Notes
- The SQLite database file (`app.db`) is created automatically in the `server` directory.
- Weather data updates come directly from Open-Meteo, so no API key is required. An active internet connection is necessary.


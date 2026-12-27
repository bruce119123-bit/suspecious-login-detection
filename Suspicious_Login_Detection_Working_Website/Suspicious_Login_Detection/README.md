# Suspicious Login Behavior Detection & Risk Scoring System

A Flask + SQLite web application that maintains per-account login history and calculates an explainable risk score when a login event is submitted.

## Features
- Email/password signup and login (passwords stored as Werkzeug password hashes).
- Account-specific login history.
- Risk score from 0–100 using new IP, device, browser, OS, city, country and failed login signals.
- LOW / MEDIUM / HIGH risk classification with reasons.
- Dashboard statistics, login history and CSV export.
- Login simulation form to test different login contexts.
- Existing `login_security.db` schema is migrated safely when the app starts.

## Run on Windows (VS Code)
1. Extract the ZIP.
2. Open the `Suspicious_Login_Detection` folder in VS Code.
3. Open Terminal → New Terminal.
4. Run `python -m venv .venv`
5. Run `.venv\Scripts\activate`
6. Run `python -m pip install -r requirements.txt`
7. Run `python app.py`
8. Open http://127.0.0.1:5000

Alternatively double-click `run.bat`.

## How to test
1. Create an account and open the dashboard.
2. Submit the first login simulation using the default values. The first login is assigned a LOW baseline score.
3. Submit the same values again. It should match the known profile and remain LOW.
4. Change the IP, device, browser, city or country and submit again. The score increases and the dashboard records the reasons.
5. Mark a login as failed to test the failed-attempt signal.
6. Open Login History or export a CSV report.

## Risk model
| Signal | Points |
|---|---:|
| New IP | 30 |
| New device | 25 |
| New browser | 10 |
| New OS | 10 |
| New city | 15 |
| New country | 20 |
| Failed login | 20 |

Scores are capped at 100. LOW = 0–30, MEDIUM = 31–60, HIGH = 61–100.

## Important limitations
This is a student prototype and a rule-based, explainable risk engine—not a production identity provider or a trained machine-learning model. The simulator records test events; it does not intercept real third-party website logins. IP and location values entered in the simulator are test data. For production, use HTTPS, secure secret management, CSRF protection, rate limiting, MFA, trusted geolocation and a proper authentication integration. The demo login event endpoint is restricted to the signed-in account.

## Project structure
```
Suspicious_Login_Detection/
├── app.py
├── database.py
├── risk_engine.py
├── login_security.db   # created automatically
├── requirements.txt
├── run.bat
├── README.md
├── templates/
│   ├── base.html
│   ├── auth.html
│   ├── dashboard.html
│   └── history.html
└── static/
    └── style.css
```

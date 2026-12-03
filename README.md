# HackerScan v1 — Local development starter

## What this version does
- Premium dark / neon-green homepage, dashboard and report pages.
- Flask backend with SQLite scan history.
- Passive checks: HTTPS redirect observation, common security headers, sampled cookie flags, server banner disclosure and HTTP status.
- URL validation and public-IP checks to reduce SSRF risk.
- Requires the user to confirm they own the target or have written permission.

## Important limitations
This is an educational starter, not a professional penetration-testing product.
It does NOT test SQL injection, XSS, IDOR, CSRF exploitability, authentication bypass,
upload vulnerabilities, or application business logic. A missing header is a
configuration observation, not proof of a vulnerability. Scores are heuristic only.
Do not scan websites without explicit authorization.

## Windows setup
1. Install Python 3.11 or newer from https://www.python.org/downloads/
2. Extract this ZIP.
3. Open Command Prompt in the extracted `HackerScan` folder.
4. Create a virtual environment:
   `py -m venv venv`
5. Activate it:
   `venv\Scripts\activate`
6. Install packages:
   `pip install -r requirements.txt`
7. Start the app:
   `py app.py`
8. Open this in your browser:
   `http://127.0.0.1:5000`

The SQLite database `hackerscan.db` is created automatically when the app starts.

## Project files
- `app.py` — Flask routes and database storage
- `scanner.py` — passive security checks
- `database.py` — reserved for future database helpers
- `templates/` — three website pages and shared layout
- `static/` — CSS and JavaScript

## Before public deployment
Change `SECRET_KEY`, disable Flask debug mode, add authentication, CSRF protection,
rate limiting, scan quotas, background jobs, audit logs, stronger egress controls,
and a formal target-authorization workflow. Keep the scanner isolated from internal
networks and cloud metadata endpoints.

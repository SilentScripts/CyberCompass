# CyberCompass

Pick a cybersecurity specialization, rate your skills in under two minutes, and see what you're missing plus the 3 best resources to learn next. Logged-in users can save results and manage them on a dashboard.

SOEN 287 (Web Programming) course project, Fall 2026.

**Team:** Oshozemhe Akpeokhai (solo)

## Tech stack

- Python 3.9+ and Flask 3
- Jinja templates, plain HTML/CSS/JavaScript (no front-end framework)
- JSON files for storage (no database)
- Werkzeug password hashing, Flask sessions, Flask-WTF CSRF protection
- pytest for tests

## Features

- **Public (no login):** choose a specialization (Penetration Testing, Cloud Security, Network Security, Operational Security), rate each
  skill as *Unfamiliar / Familiar / Confident / Proficient*, and get:
  - skills that are already solid (rated *Proficient*),
  - missing skills ordered by priority (`gap = weight × (3 − rating)`),
  - the top 3 resources that close the biggest gaps.
- **Accounts:** register, log in, log out. Passwords are hashed (PBKDF2-SHA256), never stored as text.
- **Dashboard (logged in):** save a result with an optional note, then view, edit, and delete your
  own saved results (full CRUD). Users can only ever see their own records.
- **About page:** what CyberCompass is, a quick overview of cybersecurity (fields, hats, teams, frameworks), and who built it.
- **Live JavaScript feature:** an "X of Y skills rated" counter on the rating form.
- **Security:** server-side validation of every form, CSRF tokens on every POST form, ownership check
  on every saved-result route (returns 404 to other users), autoescaped output (no XSS),
  HttpOnly + SameSite session cookie, 16 KB request size limit, friendly error pages.

## Setup and run

```bash
# 1. Create and activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Create your .env file with a random secret key
cp .env.example .env
python3 -c "import secrets; print(secrets.token_hex(32))"
#    paste the printed value after SECRET_KEY= in .env

# 4. Run (debug mode stays off)
python3 -m flask --app app run --port 5001
```

Open <http://127.0.0.1:5001>. (Port 5001 because macOS uses port 5000 for AirPlay.)

## Run the tests

```bash
python3 -m pytest
```

## Project structure

```
app.py                 Flask routes, auth, ownership checks, validation, error pages
gap.py                 Gap calculation (pure Python, no Flask, unit-tested)
storage.py             Safe JSON read/write (lock + atomic replace)
data/taxonomy/*.json   Curated specializations: skills, weights, resources
data/runtime/          users.json and assessments.json (created at runtime, gitignored)
templates/             Jinja templates (base layout + 7 pages + error page)
static/                style.css and assess.js
tests/                 pytest tests: gap logic, auth, ownership (IDOR), validation/XSS/CSRF
```

## Data model

`data/runtime/users.json`

```json
[{ "id": "u_3f9c...", "email": "alice@example.com",
   "password_hash": "pbkdf2:sha256:1000000$...", "created_at": "2026-11-05T16:10:07+00:00" }]
```

`data/runtime/assessments.json` (ratings are stored, results are recomputed when viewed)

```json
[{ "id": "a_8b1e...", "user_id": "u_3f9c...", "spec_id": "pentest",
   "ratings": { "linux": 1, "networking": 2, "scripting": 0, "recon": 0, "webapp": 0, "methodology": 1 },
   "note": "Retake after Bandit", "created_at": "...", "updated_at": "..." }]
```

## Adding a specialization

Add a new JSON file to `data/taxonomy/` with the same shape as `pentest.json` and restart the app.
`python3 -m pytest` checks that every resource points to a real skill and that weights are 1-5.

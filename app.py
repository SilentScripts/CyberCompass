"""CyberCompass: pick a cybersecurity specialization, rate your skills, see your gaps.

Run with:  python3 -m flask --app app run --port 5001
"""

import json
import os
import re
import secrets
from datetime import datetime, timezone
from functools import wraps

from dotenv import load_dotenv
from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.security import check_password_hash, generate_password_hash

from gap import RatingError, compute_gap, parse_ratings
from storage import StorageError, read_list, update_list

# ---------------------------------------------------------------------------
# Setup and configuration
# ---------------------------------------------------------------------------

load_dotenv()  # reads .env (which is gitignored) into os.environ

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(__name__)

secret_key = os.environ.get("SECRET_KEY")
if not secret_key:
    raise RuntimeError(
        "SECRET_KEY is not set. Copy .env.example to .env and put a random key in it "
        "(see README)."
    )

app.config.update(
    SECRET_KEY=secret_key,
    DATA_DIR=os.path.join(BASE_DIR, "data", "runtime"),
    # The session cookie: JavaScript can't read it (HttpOnly), and other sites'
    # forms don't send it along with POSTs (SameSite=Lax).
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    # Only send the cookie over HTTPS when deployed with HTTPS (set to 1 in .env there).
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE") == "1",
    # Reject request bodies over 16 KB. Our biggest form is far smaller.
    MAX_CONTENT_LENGTH=16 * 1024,
    # The macOS Python here has no scrypt, which is Werkzeug's default, so pick pbkdf2.
    PASSWORD_HASH_METHOD="pbkdf2:sha256",
)

# Every POST form must include {{ csrf_token() }}, otherwise the request is rejected.
csrf = CSRFProtect(app)

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
EMAIL_MAX = 254
PASSWORD_MIN = 8
PASSWORD_MAX = 128
NOTE_MAX = 500

RATING_LABELS = {0: "Unfamiliar", 1: "Familiar", 2: "Confident", 3: "Proficient"}


# ---------------------------------------------------------------------------
# Taxonomy: the curated specializations in data/taxonomy/*.json
# ---------------------------------------------------------------------------

def load_specs():
    """Load every specialization file once, at startup. These files are ours (trusted)."""
    folder = os.path.join(BASE_DIR, "data", "taxonomy")
    specs = {}
    for filename in sorted(os.listdir(folder)):
        if filename.endswith(".json"):
            with open(os.path.join(folder, filename), encoding="utf-8") as f:
                spec = json.load(f)
            specs[spec["id"]] = spec
    return specs


SPECS = load_specs()


def get_spec(spec_id):
    """Return the specialization with this id, or None if it doesn't exist."""
    return SPECS.get(spec_id)


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def users_path():
    return os.path.join(app.config["DATA_DIR"], "users.json")


def assessments_path():
    return os.path.join(app.config["DATA_DIR"], "assessments.json")


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_id(prefix):
    # Random, so ids can't be guessed. (The ownership check is still what protects data.)
    return f"{prefix}_{secrets.token_hex(8)}"


def hash_password(password):
    return generate_password_hash(password, method=app.config["PASSWORD_HASH_METHOD"])


def find_user_by_email(email):
    for user in read_list(users_path()):
        if user["email"] == email:
            return user
    return None


def find_user_by_id(user_id):
    for user in read_list(users_path()):
        if user["id"] == user_id:
            return user
    return None


def clean_note(raw):
    """Return the stripped note, or raise ValueError if it's too long."""
    note = (raw or "").strip()
    if len(note) > NOTE_MAX:
        raise ValueError(f"Your note must be {NOTE_MAX} characters or fewer.")
    return note


def lenient_ratings(spec, form):
    """Ratings that are valid so far, used only to re-fill the form after an error."""
    ratings = {}
    for skill in spec["skills"]:
        raw = form.get(f"rating_{skill['id']}")
        if raw in ("0", "1", "2", "3"):
            ratings[skill["id"]] = int(raw)
    return ratings


@app.context_processor
def template_globals():
    """Values every template can use."""
    return {"rating_labels": RATING_LABELS, "note_max": NOTE_MAX}


# ---------------------------------------------------------------------------
# Authentication: who is logged in?
# ---------------------------------------------------------------------------

@app.before_request
def load_logged_in_user():
    """Look up the logged-in user once per request and keep it in g.user."""
    g.user = None
    user_id = session.get("user_id")
    if user_id is not None:
        g.user = find_user_by_id(user_id)
        if g.user is None:
            session.clear()  # the cookie points at a user that no longer exists


def login_required(view):
    """Decorator: send logged-out visitors to the login page."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            flash("Please log in first.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


# ---------------------------------------------------------------------------
# Authorization: is this record yours?
# ---------------------------------------------------------------------------

def get_owned_assessment(assessment_id):
    """Return the assessment only if it belongs to the logged-in user, else 404.

    Every route that touches a single saved assessment calls this FIRST.
    We answer 404 (not 403) so an attacker can't even tell whether the id exists.
    The owner comes from the signed session cookie, never from the form or URL.
    """
    for record in read_list(assessments_path()):
        if record["id"] == assessment_id and record["user_id"] == g.user["id"]:
            return record
    abort(404)


# ---------------------------------------------------------------------------
# Public pages
# ---------------------------------------------------------------------------

@app.get("/")
def index():
    return render_template("index.html", specs=list(SPECS.values()))


@app.get("/assess")
def assess():
    # GET because choosing a specialization doesn't change anything on the server.
    spec = get_spec(request.args.get("spec"))
    if spec is None:
        flash("Please choose a specialization from the list.", "error")
        return redirect(url_for("index"))
    return render_template("assess.html", spec=spec, ratings={}, mode="new")


@app.post("/results")
def results():
    spec = get_spec(request.form.get("spec"))
    if spec is None:
        flash("Please choose a specialization from the list.", "error")
        return redirect(url_for("index"))

    try:
        ratings = parse_ratings(spec, request.form)
    except RatingError as e:
        return render_template(
            "assess.html", spec=spec, ratings=lenient_ratings(spec, request.form),
            mode="new", error=str(e),
        ), 400

    result = compute_gap(spec, ratings)
    return render_template("results.html", spec=spec, ratings=ratings, result=result,
                           saved=None, note="")


# ---------------------------------------------------------------------------
# Accounts: register, log in, log out
# ---------------------------------------------------------------------------

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template("register.html", email="")

    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")
    confirm = request.form.get("confirm", "")

    errors = []
    if not email or len(email) > EMAIL_MAX or not EMAIL_RE.match(email):
        errors.append("Please enter a valid email address.")
    if len(password) < PASSWORD_MIN:
        errors.append(f"Password must be at least {PASSWORD_MIN} characters.")
    elif len(password) > PASSWORD_MAX:
        errors.append(f"Password must be {PASSWORD_MAX} characters or fewer.")
    elif password != confirm:
        errors.append("The two passwords don't match.")
    if errors:
        return render_template("register.html", email=email, errors=errors), 400

    # Hash outside the lock (it's deliberately slow), then check-and-add inside it,
    # so two sign-ups with the same email at the same moment can't both succeed.
    user = {
        "id": new_id("u"),
        "email": email,
        "password_hash": hash_password(password),
        "created_at": now_iso(),
    }

    def add_user(users):
        if any(u["email"] == email for u in users):
            return None
        users.append(user)
        return user

    if update_list(users_path(), add_user) is None:
        return render_template(
            "register.html", email=email,
            errors=["An account with that email already exists."],
        ), 400

    session.clear()
    session["user_id"] = user["id"]
    flash("Welcome! Your account is ready.", "success")
    return redirect(url_for("dashboard"))


# Used when the email doesn't exist, so a failed login takes about the same time
# either way (otherwise response time would reveal which emails have accounts).
_dummy_hash = None


def _check_against_dummy(password):
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = hash_password(secrets.token_hex(16))
    check_password_hash(_dummy_hash, password)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html", email="")

    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")

    user = find_user_by_email(email) if email else None
    if user is not None and check_password_hash(user["password_hash"], password):
        session.clear()  # start a fresh session on login
        session["user_id"] = user["id"]
        flash("Logged in.", "success")
        return redirect(url_for("dashboard"))

    if user is None:
        _check_against_dummy(password)
    # Same message for "no such email" and "wrong password".
    return render_template("login.html", email=email,
                           errors=["Incorrect email or password."]), 401


@app.post("/logout")
def logout():
    # POST (with a CSRF token) so another site can't log you out with a link or <img>.
    session.clear()
    flash("Logged out.", "success")
    return redirect(url_for("index"))


# ---------------------------------------------------------------------------
# Dashboard: create / read / update / delete your own saved assessments
# ---------------------------------------------------------------------------

@app.get("/dashboard")
@login_required
def dashboard():
    mine = [a for a in read_list(assessments_path()) if a["user_id"] == g.user["id"]]
    mine.sort(key=lambda a: a["updated_at"], reverse=True)
    return render_template("dashboard.html", assessments=mine, specs=SPECS)


@app.post("/assessments")
@login_required
def create_assessment():
    spec = get_spec(request.form.get("spec"))
    if spec is None:
        flash("Unknown specialization.", "error")
        return redirect(url_for("index"))

    try:
        ratings = parse_ratings(spec, request.form)
    except RatingError as e:
        flash(str(e), "error")
        return redirect(url_for("assess", spec=spec["id"]))

    try:
        note = clean_note(request.form.get("note"))
    except ValueError as e:
        result = compute_gap(spec, ratings)
        return render_template("results.html", spec=spec, ratings=ratings, result=result,
                               saved=None, note=request.form.get("note", "")[:NOTE_MAX],
                               error=str(e)), 400

    # We store the ratings, not the computed results: if the taxonomy improves later,
    # viewing this record recomputes the gap with the new data.
    record = {
        "id": new_id("a"),
        "user_id": g.user["id"],  # from the session, NEVER from the form
        "spec_id": spec["id"],
        "ratings": ratings,
        "note": note,
        "created_at": now_iso(),
        "updated_at": now_iso(),
    }
    update_list(assessments_path(), lambda items: items.append(record))
    flash("Result saved to your dashboard.", "success")
    return redirect(url_for("view_assessment", assessment_id=record["id"]))


@app.get("/assessments/<assessment_id>")
@login_required
def view_assessment(assessment_id):
    record = get_owned_assessment(assessment_id)
    spec = get_spec(record["spec_id"])
    if spec is None:
        flash("That specialization is no longer available.", "error")
        return redirect(url_for("dashboard"))
    try:
        result = compute_gap(spec, record["ratings"])
    except RatingError:
        # The taxonomy gained or lost a skill since this was saved.
        flash("This specialization has changed since you saved. Please re-rate your skills.",
              "error")
        return redirect(url_for("edit_assessment", assessment_id=assessment_id))
    return render_template("results.html", spec=spec, ratings=record["ratings"],
                           result=result, saved=record, note=record["note"])


@app.route("/assessments/<assessment_id>/edit", methods=["GET", "POST"])
@login_required
def edit_assessment(assessment_id):
    record = get_owned_assessment(assessment_id)  # ownership check first
    spec = get_spec(record["spec_id"])  # the spec comes from the record, not the form
    if spec is None:
        flash("That specialization is no longer available.", "error")
        return redirect(url_for("dashboard"))

    if request.method == "GET":
        return render_template("assess.html", spec=spec, ratings=record["ratings"],
                               mode="edit", record=record, note=record["note"])

    try:
        ratings = parse_ratings(spec, request.form)
        note = clean_note(request.form.get("note"))
    except (RatingError, ValueError) as e:
        return render_template(
            "assess.html", spec=spec, ratings=lenient_ratings(spec, request.form),
            mode="edit", record=record,
            note=request.form.get("note", "")[:NOTE_MAX], error=str(e),
        ), 400

    def apply_edit(items):
        # Check the owner again inside the lock, on the freshly read data.
        for item in items:
            if item["id"] == assessment_id and item["user_id"] == g.user["id"]:
                item["ratings"] = ratings
                item["note"] = note
                item["updated_at"] = now_iso()
                return True
        return False

    if not update_list(assessments_path(), apply_edit):
        abort(404)
    flash("Result updated.", "success")
    return redirect(url_for("view_assessment", assessment_id=assessment_id))


@app.post("/assessments/<assessment_id>/delete")
@login_required
def delete_assessment(assessment_id):
    get_owned_assessment(assessment_id)  # 404 unless it's yours

    def remove(items):
        items[:] = [
            item for item in items
            if not (item["id"] == assessment_id and item["user_id"] == g.user["id"])
        ]

    update_list(assessments_path(), remove)
    flash("Result deleted.", "success")
    return redirect(url_for("dashboard"))


# ---------------------------------------------------------------------------
# Error pages: never show a stack trace, always a friendly page
# ---------------------------------------------------------------------------

def error_page(status, title, message):
    return render_template("error.html", title=title, message=message), status


@app.errorhandler(404)
def not_found(e):
    return error_page(404, "Page not found", "We couldn't find that page.")


@app.errorhandler(405)
def method_not_allowed(e):
    return error_page(405, "Not allowed", "That action isn't available here.")


@app.errorhandler(413)
def too_large(e):
    return error_page(413, "Too much data", "That form submission was too large.")


@app.errorhandler(CSRFError)
def csrf_error(e):
    return error_page(400, "Form expired",
                      "Your form session expired or was invalid. Go back, reload the page, "
                      "and try again.")


@app.errorhandler(StorageError)
def storage_error(e):
    app.logger.error("Storage problem: %s", e)
    return error_page(500, "Something went wrong", "We couldn't read saved data. Try again later.")


@app.errorhandler(500)
def server_error(e):
    return error_page(500, "Something went wrong", "An unexpected error happened. Try again later.")

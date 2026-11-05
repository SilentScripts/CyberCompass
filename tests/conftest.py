"""Shared test setup. pytest runs this before any test file."""

import os
import sys

import pytest

# Make `import app` work from the tests folder.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Tests never need the real .env secret.
os.environ.setdefault("SECRET_KEY", "test-only-secret")

from app import app as flask_app  # noqa: E402


@pytest.fixture
def app(tmp_path):
    """The Flask app, writing its JSON files into a fresh temp folder for each test."""
    flask_app.config.update(
        TESTING=True,
        WTF_CSRF_ENABLED=False,  # tests post forms directly; CSRF is tested separately
        DATA_DIR=str(tmp_path),
        PASSWORD_HASH_METHOD="pbkdf2:sha256:1000",  # fast hashing, tests only
    )
    yield flask_app
    flask_app.config["WTF_CSRF_ENABLED"] = True


@pytest.fixture
def client(app):
    return app.test_client()


def register(client, email="alice@example.com", password="correct-horse"):
    return client.post("/register", data={
        "email": email, "password": password, "confirm": password,
    })


def login(client, email="alice@example.com", password="correct-horse"):
    return client.post("/login", data={"email": email, "password": password})


def all_confident_form(spec_id="pentest"):
    from app import SPECS
    form = {"spec": spec_id}
    for skill in SPECS[spec_id]["skills"]:
        form[f"rating_{skill['id']}"] = "2"
    return form

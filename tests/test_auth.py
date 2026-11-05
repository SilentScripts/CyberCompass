import json
import os

from conftest import login, register


def read_users(app):
    with open(os.path.join(app.config["DATA_DIR"], "users.json")) as f:
        return json.load(f)


def test_register_works_and_logs_in(client):
    response = register(client)
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/dashboard")
    assert client.get("/dashboard").status_code == 200


def test_password_is_hashed_not_stored(app, client):
    register(client, password="super-secret-pw")
    raw = open(os.path.join(app.config["DATA_DIR"], "users.json")).read()
    assert "super-secret-pw" not in raw
    user = read_users(app)[0]
    assert user["password_hash"].startswith("pbkdf2:sha256")
    assert set(user) == {"id", "email", "password_hash", "created_at"}


def test_duplicate_email_rejected_case_insensitive(app, client):
    register(client, email="alice@example.com")
    client.post("/logout")
    response = register(client, email="ALICE@Example.com")
    assert response.status_code == 400
    assert b"already exists" in response.data
    assert len(read_users(app)) == 1


def test_register_validation(client):
    assert register(client, email="not-an-email").status_code == 400
    assert register(client, password="short").status_code == 400
    assert register(client, email="a" * 250 + "@x.com").status_code == 400
    response = client.post("/register", data={
        "email": "bob@example.com", "password": "longenough1", "confirm": "different1",
    })
    assert response.status_code == 400
    # Completely missing fields must not crash
    assert client.post("/register", data={}).status_code == 400


def test_login_logout_flow(client):
    register(client)
    client.post("/logout")
    assert client.get("/dashboard").status_code == 302  # logged out -> redirected

    response = login(client)
    assert response.status_code == 302
    assert client.get("/dashboard").status_code == 200


def test_wrong_password_and_unknown_email_get_same_message(client):
    register(client)
    client.post("/logout")
    wrong_pw = login(client, password="wrong-password")
    no_user = login(client, email="nobody@example.com")
    assert wrong_pw.status_code == no_user.status_code == 401
    assert b"Incorrect email or password." in wrong_pw.data
    assert b"Incorrect email or password." in no_user.data
    assert client.get("/dashboard").status_code == 302


def test_logout_requires_post(client):
    register(client)
    assert client.get("/logout").status_code == 405
    assert client.get("/dashboard").status_code == 200  # still logged in

"""The attack defended against: IDOR (Insecure Direct Object Reference).

User B learns the id of user A's saved result (e.g. from a shared screenshot of the
URL) and tries to read, edit, or delete it by typing that URL. Every attempt must 404.
"""

import json
import os

from conftest import all_confident_form, login, register


def save_result(client, note="mine"):
    form = all_confident_form()
    form["note"] = note
    response = client.post("/assessments", data=form)
    assert response.status_code == 302
    return response.headers["Location"].rsplit("/", 1)[-1]  # the new id


def read_assessments(app):
    with open(os.path.join(app.config["DATA_DIR"], "assessments.json")) as f:
        return json.load(f)


def test_owner_can_crud_their_own_result(app, client):
    register(client)
    aid = save_result(client)

    assert client.get(f"/assessments/{aid}").status_code == 200
    assert b"mine" in client.get("/dashboard").data

    edit = all_confident_form()
    edit["rating_linux"] = "0"
    edit["note"] = "updated"
    assert client.post(f"/assessments/{aid}/edit", data=edit).status_code == 302
    record = read_assessments(app)[0]
    assert record["ratings"]["linux"] == 0
    assert record["note"] == "updated"

    assert client.post(f"/assessments/{aid}/delete").status_code == 302
    assert read_assessments(app) == []


def test_other_user_gets_404_for_everything(app, client):
    register(client, email="alice@example.com")
    aid = save_result(client, note="alice's secret note")
    client.post("/logout")

    register(client, email="bob@example.com")
    assert client.get(f"/assessments/{aid}").status_code == 404
    assert client.get(f"/assessments/{aid}/edit").status_code == 404
    edit = all_confident_form()
    edit["note"] = "hacked"
    assert client.post(f"/assessments/{aid}/edit", data=edit).status_code == 404
    assert client.post(f"/assessments/{aid}/delete").status_code == 404
    assert b"alice's secret note" not in client.get("/dashboard").data

    # Alice's record is untouched
    records = read_assessments(app)
    assert len(records) == 1
    assert records[0]["note"] == "alice's secret note"


def test_user_id_in_form_is_ignored(app, client):
    register(client, email="alice@example.com")
    client.post("/logout")
    register(client, email="bob@example.com")

    form = all_confident_form()
    form["user_id"] = "u_someone_else"  # attacker tries to save into another account
    client.post("/assessments", data=form)
    bob_id = json.load(open(os.path.join(app.config["DATA_DIR"], "users.json")))[1]["id"]
    assert read_assessments(app)[0]["user_id"] == bob_id


def test_logged_out_visitor_is_redirected(client):
    register(client)
    aid = save_result(client)
    client.post("/logout")

    for url in ["/dashboard", f"/assessments/{aid}", f"/assessments/{aid}/edit"]:
        response = client.get(url)
        assert response.status_code == 302
        assert "/login" in response.headers["Location"]
    assert client.post(f"/assessments/{aid}/delete").status_code == 302
    assert client.post("/assessments", data=all_confident_form()).status_code == 302


def test_unknown_id_is_404(client):
    register(client)
    assert client.get("/assessments/a_doesnotexist").status_code == 404

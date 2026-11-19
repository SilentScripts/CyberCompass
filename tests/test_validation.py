"""Bad input must give a friendly page, never a crash (500)."""

from conftest import all_confident_form, register


def test_public_pages_load(client):
    assert client.get("/").status_code == 200
    assert client.get("/assess?spec=pentest").status_code == 200
    assert client.get("/register").status_code == 200
    assert client.get("/login").status_code == 200


def test_unknown_or_missing_spec_redirects_home(client):
    assert client.get("/assess").status_code == 302
    assert client.get("/assess?spec=../../etc/passwd").status_code == 302
    assert client.post("/results", data={}).status_code == 302


def test_results_happy_path(client):
    form = all_confident_form()
    form["rating_webapp"] = "0"
    response = client.post("/results", data=form)
    assert response.status_code == 200
    assert b"Web application testing" in response.data
    assert b"PortSwigger" in response.data


def test_tampered_ratings_show_message(client):
    for bad in ["4", "-1", "abc", "", "<script>"]:
        form = all_confident_form()
        form["rating_linux"] = bad
        response = client.post("/results", data=form)
        assert response.status_code == 400
        assert b"Linux command line" in response.data

    form = all_confident_form()
    del form["rating_linux"]
    assert client.post("/results", data=form).status_code == 400


def test_note_too_long_rejected(client):
    register(client)
    form = all_confident_form()
    form["note"] = "x" * 501
    response = client.post("/assessments", data=form)
    assert response.status_code == 400
    assert b"500 characters" in response.data


def test_note_with_script_is_escaped(client):
    register(client)
    form = all_confident_form()
    form["note"] = "<script>alert(1)</script>"
    response = client.post("/assessments", data=form, follow_redirects=True)
    assert response.status_code == 200
    assert b"<script>alert(1)</script>" not in response.data
    assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in response.data
    assert b"<script>alert(1)" not in client.get("/dashboard").data


def test_unknown_page_is_friendly_404(client):
    response = client.get("/no-such-page")
    assert response.status_code == 404
    assert b"Page not found" in response.data

import pytest
from bs4 import BeautifulSoup
from werkzeug.security import generate_password_hash

from db import Database


@pytest.fixture
def client(tmp_path, monkeypatch):
    database_path = tmp_path / "test.sqlite3"
    uploads_path = tmp_path / "uploads"

    monkeypatch.setenv("DATABASE_PATH", str(database_path))
    monkeypatch.setenv("UPLOAD_FOLDER", str(uploads_path))

    from app import create_app

    application = create_app({
        "TESTING": True,
        "SECRET_KEY": "test-secret-key",
        "DATABASE": database_path,
        "UPLOAD_FOLDER": uploads_path,
    })

    db = Database(database_path)
    password_hash = generate_password_hash("TestPassword123!")
    application.config["TEST_USER_ID"] = db.create_user(
        "testuser", "user@example.test", password_hash
    )
    application.config["TEST_ADMIN_ID"] = db.create_admin(
        "testadmin", "admin@example.test", password_hash
    )

    return application.test_client()


def authorize(client, role="user"):
    key = "TEST_ADMIN_ID" if role == "admin" else "TEST_USER_ID"
    with client.session_transaction() as session:
        session["user_id"] = client.application.config[key]


def test_guest_header(client):
    response = client.get("/")
    assert response.status_code == 200

    header = BeautifulSoup(response.data, "html.parser").header
    assert header is not None
    assert header.find("a", href="/") is not None
    assert header.find("a", href="/login") is not None
    assert header.find("a", href="/register") is not None
    assert header.find("a", href="/upload") is None
    assert header.find("a", href="/my-videos") is None
    assert header.find("a", href="/admin") is None
    assert header.find("form", action="/logout") is None


def test_user_header(client):
    authorize(client)
    response = client.get("/")
    assert response.status_code == 200

    header = BeautifulSoup(response.data, "html.parser").header
    assert header is not None
    assert "testuser" in header.get_text()
    assert header.find("a", href="/upload") is not None
    assert header.find("a", href="/my-videos") is not None
    assert header.find("form", action="/logout") is not None
    assert header.find("a", href="/login") is None
    assert header.find("a", href="/register") is None
    assert header.find("a", href="/admin") is None


def test_admin_header(client):
    authorize(client, role="admin")
    response = client.get("/")
    assert response.status_code == 200

    header = BeautifulSoup(response.data, "html.parser").header
    assert header is not None
    assert header.find("a", href="/admin") is not None
    assert client.get("/admin").status_code == 200


def test_shared_header_and_footer(client):
    for path in ["/", "/login", "/register"]:
        response = client.get(path)
        assert response.status_code == 200, path

        page = BeautifulSoup(response.data, "html.parser")
        assert page.header is not None, path
        assert page.footer is not None, path
        assert page.footer.find("a", href="/") is not None, path


def test_css_is_connected_and_served(client):
    response = client.get("/")
    page = BeautifulSoup(response.data, "html.parser")
    stylesheet = page.find("link", rel="stylesheet")
    assert stylesheet is not None

    css_response = client.get(stylesheet["href"])
    assert css_response.status_code == 200
    assert css_response.mimetype == "text/css"
    assert css_response.data.strip()


def test_logout_ends_session(client):
    authorize(client)
    page = BeautifulSoup(client.get("/").data, "html.parser")
    assert page.header is not None
    form = page.header.find("form", action="/logout")
    assert form is not None
    assert form.get("method", "get").lower() == "post"

    csrf_input = form.find("input", attrs={"name": "csrf_token"})
    assert csrf_input is not None
    assert csrf_input.get("value")

    response = client.post(
        form["action"],
        data={"csrf_token": csrf_input["value"]},
        follow_redirects=True,
    )
    assert response.status_code == 200

    with client.session_transaction() as session:
        assert "user_id" not in session

    header = BeautifulSoup(response.data, "html.parser").header
    assert header is not None
    assert header.find("a", href="/login") is not None
    assert header.find("form", action="/logout") is None


def test_logout_without_csrf_is_rejected(client):
    authorize(client)
    client.get("/")

    response = client.post("/logout")
    assert response.status_code == 400

    with client.session_transaction() as session:
        assert session["user_id"] == client.application.config["TEST_USER_ID"]


def test_user_cannot_access_admin(client):
    authorize(client)
    response = client.get("/admin")
    assert response.status_code == 403

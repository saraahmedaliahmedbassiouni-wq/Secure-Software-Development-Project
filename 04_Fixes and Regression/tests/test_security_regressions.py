import os
import re
from pathlib import Path
import sys
from io import BytesIO

import pytest

# Tests must not depend on a production secret or fixed demo credentials.
os.environ.setdefault("SECRET_KEY", "pytest-only-secret-change-before-deployment")
os.environ.setdefault("CYBERRANGE_ADMIN_PASSWORD", "Admin_Test_Password_2026!")
os.environ.setdefault("CYBERRANGE_MAYA_PASSWORD", "Maya_Test_Password_2026!")
os.environ.setdefault("CYBERRANGE_OMAR_PASSWORD", "Omar_Test_Password_2026!")
os.environ.setdefault("CYBERRANGE_SARA_PASSWORD", "Sara_Test_Password_2026!")

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app import app, db, setup  # noqa: E402


@pytest.fixture
def client(tmp_path):
    database_path = tmp_path / "cyberrange-test.sqlite"
    upload_path = tmp_path / "uploads"
    upload_path.mkdir()
    app.config.update(
        TESTING=True,
        DATABASE=str(database_path),
        UPLOAD_FOLDER=str(upload_path),
        SECRET_KEY=os.environ["SECRET_KEY"],
        SESSION_COOKIE_SECURE=False,
    )
    with app.app_context():
        setup()
    return app.test_client()


def get_csrf(client, path):
    response = client.get(path)
    assert response.status_code == 200
    match = re.search(rb'name="_csrf_token" value="([^"]+)"', response.data)
    assert match, f"No CSRF token found on {path}"
    return match.group(1).decode("utf-8")


def login(client, username="maya", password=None):
    if password is None:
        password = os.environ["CYBERRANGE_MAYA_PASSWORD"]
    token = get_csrf(client, "/login")
    response = client.post(
        "/login",
        data={"identity": username, "password": password, "_csrf_token": token},
        follow_redirects=False,
    )
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/dashboard")


def test_secret_key_has_no_known_development_fallback():
    assert app.config["SECRET_KEY"] != "cyberrange-dev-secret-change-me"
    assert len(app.config["SECRET_KEY"]) >= 32
    assert os.environ.get("SECRET_KEY")


def test_login_page_does_not_disclose_demo_passwords(client):
    response = client.get("/login")
    assert response.status_code == 200
    assert b"AdminPass!2026" not in response.data
    assert b"MayaPass!2026" not in response.data


def test_profile_cannot_promote_player_to_admin(client):
    login(client)
    token = get_csrf(client, "/profile")
    response = client.post(
        "/profile",
        data={"email": "maya-new@cyberrange.local", "role": "admin", "_csrf_token": token},
    )
    assert response.status_code == 302
    assert client.get("/manage").status_code == 403
    with app.app_context():
        role = db().execute("SELECT role FROM users WHERE username='maya'").fetchone()["role"]
        assert role == "player"


def test_login_identity_is_not_sql_injection(client):
    token = get_csrf(client, "/login")
    response = client.post(
        "/login",
        data={
            "identity": "' OR 1=1 -- ",
            "password": "not-the-account-password",
            "_csrf_token": token,
        },
    )
    assert response.status_code == 200
    assert b"Invalid credentials" in response.data
    assert b"CyberRange Operations Hub" not in response.data


def test_state_changing_request_requires_csrf_token(client):
    login(client)
    response = client.post("/profile", data={"email": "forged@cyberrange.local"})
    assert response.status_code == 400


def test_search_query_is_parameterized(client):
    login(client)
    response = client.get("/search", query_string={"q": "' OR 1=1 -- "})
    assert response.status_code == 200
    assert b"Cookie Crumbs" not in response.data
    assert b"Hidden in Plain Sight" not in response.data


def test_search_input_is_not_evaluated_as_a_jinja_template(client):
    login(client)
    response = client.get("/search", query_string={"q": "{{7*7}}"})
    assert response.status_code == 200
    assert b"{{7*7}}" in response.data
    assert b">49<" not in response.data


def test_challenge_api_does_not_disclose_secret_fields(client):
    login(client)
    response = client.get("/api/challenge/1")
    assert response.status_code == 200
    assert "flag_hash" not in response.json
    assert "hint" not in response.json


def test_unpublished_challenge_is_not_accessible(client):
    login(client)
    assert client.get("/challenge/3").status_code == 404
    assert client.get("/api/challenge/3").status_code == 404
    token = get_csrf(client, "/challenge/1")
    assert client.post(
        "/submit/3", data={"flag": "flag{teams_need_boundaries}", "_csrf_token": token}
    ).status_code == 404
    response = client.get("/competition/1")
    assert b"Team Spirit" not in response.data


def test_team_activity_is_limited_to_team_members_and_hides_flag_values(client):
    login(client)
    token = get_csrf(client, "/challenge/1")
    client.post(
        "/submit/1",
        data={"flag": "not-the-flag", "_csrf_token": token},
    )
    assert client.get("/api/team/2/activity").status_code == 403
    response = client.get("/api/team/1/activity")
    assert response.status_code == 200
    assert len(response.json) == 1
    assert "submitted_flag" not in response.json[0]


def test_upload_filename_cannot_escape_upload_directory(client, tmp_path):
    # The author account is seeded only when its password is explicitly configured.
    token = get_csrf(client, "/login")
    client.post(
        "/login",
        data={
            "identity": "sara",
            "password": os.environ["CYBERRANGE_SARA_PASSWORD"],
            "_csrf_token": token,
        },
    )
    token = get_csrf(client, "/manage/new")
    outside_target = Path(app.config["UPLOAD_FOLDER"]).parent / "upload-poc.txt"
    response = client.post(
        "/manage/new",
        data={
            "title": "Upload test",
            "category": "Test",
            "description": "Test challenge",
            "points": "1",
            "flag": "flag{upload_test}",
            "hint": "",
            "_csrf_token": token,
            "file": (BytesIO(b"safe test content"), "../upload-poc.txt"),
        },
        content_type="multipart/form-data",
    )
    assert response.status_code == 302
    assert not outside_target.exists()
    with app.app_context():
        stored = db().execute(
            "SELECT file_name FROM challenges WHERE title='Upload test'"
        ).fetchone()["file_name"]
    assert stored
    assert ".." not in stored and "/" not in stored and "\\" not in stored


def test_download_endpoint_rejects_path_traversal(client):
    login(client)
    response = client.get("/challenge-file/../../app.py")
    assert response.status_code == 404


def test_correct_flag_awards_points_only_once(client):
    login(client)
    token = get_csrf(client, "/challenge/1")
    for _ in range(2):
        response = client.post(
            "/submit/1",
            data={"flag": "flag{cookie_crumbs}", "_csrf_token": token},
        )
        assert response.status_code == 302
    with app.app_context():
        count = db().execute(
            "SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=1"
        ).fetchone()[0]
        assert count == 1


def test_challenge_description_is_html_escaped(client):
    token = get_csrf(client, "/login")
    client.post(
        "/login",
        data={
            "identity": "sara",
            "password": os.environ["CYBERRANGE_SARA_PASSWORD"],
            "_csrf_token": token,
        },
    )
    token = get_csrf(client, "/manage/new")
    response = client.post(
        "/manage/new",
        data={
            "title": "XSS regression",
            "category": "Web",
            "description": "<script>alert(1)</script>",
            "points": "1",
            "flag": "flag{xss_test}",
            "hint": "",
            "_csrf_token": token,
        },
    )
    assert response.status_code == 302
    with app.app_context():
        challenge_id = db().execute(
            "SELECT id FROM challenges WHERE title='XSS regression'"
        ).fetchone()["id"]
    page_response = client.get(f"/challenge/{challenge_id}")
    assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in page_response.data
    assert b"<script>alert(1)</script>" not in page_response.data

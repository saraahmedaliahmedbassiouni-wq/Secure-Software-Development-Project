import os
import sys
from pathlib import Path

import pytest

os.environ.setdefault("SECRET_KEY", "pytest-only-secret-change-before-deployment")
PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
from app import app  # noqa: E402


def test_login_page_loads(tmp_path):
    upload_path = tmp_path / "uploads"
    upload_path.mkdir()
    app.config.update(
        TESTING=True,
        SECRET_KEY=os.environ["SECRET_KEY"],
        DATABASE=str(tmp_path / "smoke.sqlite"),
        UPLOAD_FOLDER=str(upload_path),
        SESSION_COOKIE_SECURE=False,
    )
    client = app.test_client()
    response = client.get("/login")
    assert response.status_code == 200
    assert b"Sign in to CyberRange" in response.data

from __future__ import annotations

import os

from fastapi.testclient import TestClient

from app import auth
from app.main import app


def test_hash_and_verify_password():
    stored = auth.hash_password("SyntheticPass!123")
    assert auth.verify_password("SyntheticPass!123", stored)
    assert not auth.verify_password("wrong", stored)


def test_default_users_created():
    auth.ensure_default_users()
    assert auth.authenticate("admin", "SyntheticTestAegis!2026")["role"] == "admin"
    assert auth.authenticate("analyst", "SyntheticTestAnalyst!2026")["role"] == "analyst"


def test_wrong_password_rejected():
    auth.ensure_default_users()
    assert auth.authenticate("admin", "wrong") is None


def test_session_and_logout():
    auth.ensure_default_users()
    user = auth.authenticate("admin", "SyntheticTestAegis!2026")
    token = auth.create_session(user)
    assert auth.user_from_token(token)["username"] == "admin"
    auth.logout(token)
    assert auth.user_from_token(token) is None


def test_role_permissions():
    assert auth.has_permission({"role": "admin"}, "write")
    assert auth.has_permission({"role": "analyst"}, "evaluate")
    assert auth.has_permission({"role": "auditor"}, "export")
    assert not auth.has_permission({"role": "viewer"}, "write")


def test_login_and_me_endpoint():
    client = TestClient(app)
    response = client.post("/api/auth/login", json={"username": "admin", "password": "SyntheticTestAegis!2026"})
    assert response.status_code == 200
    token = response.json()["token"]
    me = client.get("/api/auth/me", headers={"X-AEGIS-Token": token})
    assert me.status_code == 200 and me.json()["user"]["role"] == "admin"


def test_auth_required_blocks_unauthenticated():
    os.environ["AEGIS_AUTH_REQUIRED"] = "1"
    try:
        client = TestClient(app)
        assert client.get("/api/soc/summary").status_code == 401
        login = client.post("/api/auth/login", json={"username": "admin", "password": "SyntheticTestAegis!2026"}).json()
        assert client.get("/api/soc/summary", headers={"X-AEGIS-Token": login["token"]}).status_code == 200
    finally:
        os.environ.pop("AEGIS_AUTH_REQUIRED", None)
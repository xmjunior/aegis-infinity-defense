"""Local authentication, RBAC, tenant scoping and session management."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import Depends, Header, HTTPException, Request

from .db import connect, transaction
from .models import utc_now

ROLE_PERMISSIONS = {
    "admin": {"*"},
    "analyst": {"read", "write", "evaluate", "respond", "export"},
    "auditor": {"read", "export"},
    "viewer": {"read"},
}

DEFAULT_USERS = [
    ("USR-ADMIN", "admin", os.environ.get("AEGIS_ADMIN_PASSWORD"), "admin", None),
    ("USR-ANALYST", "analyst", os.environ.get("AEGIS_ANALYST_PASSWORD"), "analyst", None),
    ("USR-AUDITOR", "auditor", os.environ.get("AEGIS_AUDITOR_PASSWORD"), "auditor", None),
    ("USR-VIEWER", "viewer", os.environ.get("AEGIS_VIEWER_PASSWORD"), "viewer", None),
]

PUBLIC_PATHS = {"/", "/health", "/api/auth/login"}


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120000)
    return "pbkdf2_sha256$120000$" + salt.hex() + "$" + digest.hex()


def verify_password(password: str, stored: str) -> bool:
    try:
        algorithm, iterations, salt_hex, digest_hex = stored.split("$")
        if algorithm != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iterations))
        return hmac.compare_digest(digest.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


def ensure_default_users() -> None:
    with transaction() as db:
        for user_id, username, password, role, client_id in DEFAULT_USERS:
            if password and not db.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
                db.execute(
                    "INSERT INTO users(id,username,password_hash,role,client_id,active,created_at) VALUES(?,?,?,?,?,1,?)",
                    (user_id, username, hash_password(password), role, client_id, utc_now()),
                )


def create_user(username: str, password: str, role: str = "viewer", client_id: str | None = None) -> dict[str, Any]:
    if role not in ROLE_PERMISSIONS:
        raise ValueError("ROL_INVALIDO")
    user_id = f"USR-{uuid.uuid4().hex[:10].upper()}"
    with transaction() as db:
        if db.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
            raise ValueError("USUARIO_YA_EXISTE")
        db.execute("INSERT INTO users(id,username,password_hash,role,client_id,active,created_at) VALUES(?,?,?,?,?,1,?)", (user_id, username, hash_password(password), role, client_id, utc_now()))
    return {"id": user_id, "username": username, "role": role, "client_id": client_id, "active": True}


def authenticate(username: str, password: str) -> dict[str, Any] | None:
    ensure_default_users()
    with connect() as db:
        row = db.execute("SELECT * FROM users WHERE username=? AND active=1", (username,)).fetchone()
    if not row or not verify_password(password, row["password_hash"]):
        return None
    return {"id": row["id"], "username": row["username"], "role": row["role"], "client_id": row["client_id"], "active": True}


def create_session(user: dict[str, Any], ttl_hours: int = 8) -> str:
    token = secrets.token_urlsafe(32)
    expires = (datetime.now(timezone.utc) + timedelta(hours=ttl_hours)).isoformat(timespec="seconds").replace("+00:00", "Z")
    with transaction() as db:
        db.execute("INSERT INTO sessions(token_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)", (hashlib.sha256(token.encode()).hexdigest(), user["id"], expires, utc_now()))
    return token


def logout(token: str) -> None:
    with transaction() as db:
        db.execute("DELETE FROM sessions WHERE token_hash=?", (hashlib.sha256(token.encode()).hexdigest(),))


def user_from_token(token: str | None) -> dict[str, Any] | None:
    if not token:
        return None
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    with connect() as db:
        row = db.execute(
            "SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.active=1",
            (token_hash, utc_now()),
        ).fetchone()
    if not row:
        return None
    return {"id": row["id"], "username": row["username"], "role": row["role"], "client_id": row["client_id"], "active": True}


def has_permission(user: dict[str, Any] | None, permission: str) -> bool:
    if not user or user.get("active") is False:
        return False
    permissions = ROLE_PERMISSIONS.get(user.get("role", "viewer"), set())
    return "*" in permissions or permission in permissions


def auth_required() -> bool:
    return os.environ.get("AEGIS_AUTH_REQUIRED", "1") != "0"


def is_admin(user: dict[str, Any] | None) -> bool:
    return bool(user and user.get("role") == "admin")


def effective_client_id(user: dict[str, Any], requested: str | None = None) -> str | None:
    if is_admin(user):
        return requested
    if not user.get("client_id"):
        raise HTTPException(status_code=403, detail="CLIENTE_NO_ASIGNADO")
    if requested and requested not in {"global", ""} and requested != user["client_id"]:
        raise HTTPException(status_code=403, detail="ACCESO_ENTRE_CLIENTES_DENEGADO")
    return user["client_id"]


def ensure_client_access(user: dict[str, Any], client_id: str) -> None:
    if is_admin(user):
        return
    if not user.get("client_id") or user["client_id"] != client_id:
        raise HTTPException(status_code=403, detail="ACCESO_ENTRE_CLIENTES_DENEGADO")


def current_user(
    request: Request,
    authorization: str | None = Header(default=None),
    x_aegis_token: str | None = Header(default=None),
) -> dict[str, Any]:
    ensure_default_users()
    path = request.url.path
    token = x_aegis_token or (authorization[7:].strip() if authorization and authorization.lower().startswith("bearer ") else None)
    user = user_from_token(token)
    if user:
        return user
    if not auth_required() and path.startswith("/api/"):
        return {"id": "LOCAL", "username": "local-admin", "role": "admin", "client_id": None, "active": True}
    if path in PUBLIC_PATHS or path.startswith("/api/i18n/") or path.startswith("/assets/"):
        return {"id": "PUBLIC", "username": "public", "role": "public", "client_id": None, "active": False}
    raise HTTPException(status_code=401, detail="AUTH_REQUIRED")


def require_permission(permission: str):
    def dependency(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        if not has_permission(user, permission):
            raise HTTPException(status_code=403, detail=f"PERMISO_INSUFICIENTE:{permission}")
        return user
    return dependency


def require_admin(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    if not is_admin(user):
        raise HTTPException(status_code=403, detail="PERMISO_ADMINISTRADOR_REQUERIDO")
    return user

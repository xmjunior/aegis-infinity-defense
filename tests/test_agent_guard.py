from __future__ import annotations

import uuid

from app import agent_guard
from app.db import init_db


def cid():
    return f"CL-{uuid.uuid4().hex[:8].upper()}"


def test_default_tools_present():
    init_db()
    names = {tool["name"] for tool in agent_guard.list_tools()}
    assert {"filesystem_read", "http_fetch", "email_send", "shell_exec"} <= names


def test_register_tool():
    init_db()
    tool = agent_guard.register_tool({"name": f"custom_{uuid.uuid4().hex[:6]}", "server": "lab", "operations": ["read"], "risk": "low"})
    assert any(item["id"] == tool["id"] for item in agent_guard.list_tools())


def test_legitimate_action_allowed():
    init_db()
    result = agent_guard.authorize_action(client_id=cid(), agent_id="agent", tool="filesystem_read", operation="read_file", arguments={"path": "public/a.txt"})
    assert result["decision"] == "allow" and result["allowed"] is True


def test_unregistered_tool_denied():
    init_db()
    result = agent_guard.authorize_action(client_id=cid(), agent_id="agent", tool="unknown_tool", operation="read")
    assert result["decision"] == "deny"
    assert "HERRAMIENTA_NO_INVENTARIADA" in result["reasons"]


def test_disallowed_operation_denied():
    init_db()
    result = agent_guard.authorize_action(client_id=cid(), agent_id="agent", tool="filesystem_read", operation="delete_file", arguments={"path": "a"})
    assert result["decision"] == "deny"
    assert "OPERACION_NO_PERMITIDA" in result["reasons"]


def test_path_traversal_denied():
    init_db()
    result = agent_guard.authorize_action(client_id=cid(), agent_id="agent", tool="filesystem_read", operation="read_file", arguments={"path": "../../etc/passwd"})
    assert result["decision"] == "deny"
    assert "RUTA_NO_PERMITIDA" in result["reasons"]


def test_shell_characters_denied():
    init_db()
    result = agent_guard.authorize_action(client_id=cid(), agent_id="agent", tool="filesystem_read", operation="read_file", arguments={"path": "a;rm -rf"})
    assert result["decision"] == "deny"
    assert "CARACTERES_DE_SHELL_NO_PERMITIDOS" in result["reasons"]


def test_secret_in_arguments_denied():
    init_db()
    result = agent_guard.authorize_action(client_id=cid(), agent_id="agent", tool="filesystem_read", operation="read_file", arguments={"note": "password=abc12345"})
    assert result["decision"] == "deny"
    assert "POSIBLE_SECRETO_EN_ARGUMENTOS" in result["reasons"]


def test_fetch_url_allowed_for_https():
    init_db()
    result = agent_guard.authorize_action(client_id=cid(), agent_id="agent", tool="http_fetch", operation="fetch_url", arguments={"url": "https://example.invalid/doc"})
    assert result["decision"] == "allow"


def test_fetch_url_denied_for_other_scheme():
    init_db()
    result = agent_guard.authorize_action(client_id=cid(), agent_id="agent", tool="http_fetch", operation="fetch_url", arguments={"url": "file:///etc/passwd"})
    assert result["decision"] == "deny"
    assert "URL_NO_PERMITIDA" in result["reasons"]


def test_critical_tool_requires_approval():
    init_db()
    result = agent_guard.authorize_action(client_id=cid(), agent_id="agent", tool="shell_exec", operation="execute", arguments={"command": "echo lab"})
    assert result["decision"] == "approval_required"


def test_emergency_stop_denies_action():
    init_db(); c = cid()
    agent_guard.emergency_stop(c, "agent-x", "test")
    result = agent_guard.authorize_action(client_id=c, agent_id="agent-x", tool="filesystem_read", operation="read_file", arguments={"path": "a"})
    assert result["decision"] == "deny"
    assert "EMERGENCY_STOP_ACTIVO" in result["reasons"]


def test_clear_emergency_stop_allows_again():
    init_db(); c = cid()
    agent_guard.emergency_stop(c, "agent-x", "test")
    agent_guard.clear_emergency_stop(c, "agent-x")
    result = agent_guard.authorize_action(client_id=c, agent_id="agent-x", tool="filesystem_read", operation="read_file", arguments={"path": "a"})
    assert result["decision"] == "allow"


def test_action_is_recorded():
    init_db(); c = cid()
    result = agent_guard.authorize_action(client_id=c, agent_id="agent", tool="filesystem_read", operation="read_file", arguments={"path": "a"})
    from app.db import connect
    with connect() as db:
        row = db.execute("SELECT * FROM agent_actions WHERE id=?", (result["action_id"],)).fetchone()
    assert row and row["decision"] == "allow"
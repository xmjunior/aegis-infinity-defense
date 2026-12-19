"""Advanced AEGIS Agent Guard: permissions, approvals, limits and safe lab executor."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlparse

from .db import connect, transaction
from .models import utc_now

DEFAULT_TOOLS = [
    ("MCP-LAB-FS", "global", "filesystem_read", "mcp-lab-filesystem", ["read_file", "list_directory"], "medium"),
    ("MCP-LAB-NET", "global", "http_fetch", "mcp-lab-network", ["fetch_url"], "high"),
    ("MCP-LAB-EMAIL", "global", "email_send", "mcp-lab-email", ["send_email"], "high"),
    ("MCP-LAB-SHELL", "global", "shell_exec", "mcp-lab-shell", ["execute"], "critical"),
]
MAX_ACTIONS_PER_MINUTE = 30
ALLOWED_URL_HOSTS = {"example.invalid", "localhost", "127.0.0.1"}


def ensure_default_tools() -> None:
    with transaction() as db:
        for tool_id, client_id, name, server, operations, risk in DEFAULT_TOOLS:
            if not db.execute("SELECT 1 FROM agent_tools WHERE id=?", (tool_id,)).fetchone():
                db.execute(
                    "INSERT INTO agent_tools(id,client_id,name,server,operations_json,risk,active,created_at) VALUES(?,?,?,?,?,?,1,?)",
                    (tool_id, client_id, name, server, json.dumps(operations), risk, utc_now()),
                )


def list_tools(client_id: str = "global") -> list[dict[str, Any]]:
    ensure_default_tools()
    with connect() as db:
        rows = db.execute("SELECT * FROM agent_tools WHERE client_id IN ('global',?) ORDER BY name", (client_id,)).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        item["operations"] = json.loads(item.pop("operations_json") or "[]")
        item["active"] = bool(item["active"])
        result.append(item)
    return result


def register_tool(tool: dict[str, Any]) -> dict[str, Any]:
    ensure_default_tools()
    tool_id = tool.get("id") or f"TOOL-{uuid.uuid4().hex[:10].upper()}"
    with transaction() as db:
        db.execute(
            "INSERT OR REPLACE INTO agent_tools(id,client_id,name,server,operations_json,risk,active,created_at) VALUES(?,?,?,?,?,?,?,?)",
            (tool_id, tool.get("client_id", "global"), tool.get("name", "tool"), tool.get("server", "local"), json.dumps(tool.get("operations", [])), tool.get("risk", "medium"), int(bool(tool.get("active", True))), utc_now()),
        )
    return next(item for item in list_tools(tool.get("client_id", "global")) if item["id"] == tool_id)


def _validate_arguments(operation: str, arguments: dict[str, Any]) -> list[str]:
    issues: list[str] = []
    if not isinstance(arguments, dict):
        return ["ARGUMENTOS_INVALIDOS"]
    raw = json.dumps(arguments, ensure_ascii=False, sort_keys=True)
    if len(raw.encode("utf-8")) > 8000:
        issues.append("ARGUMENTOS_DEMASIADO_GRANDES")
    for key, value in arguments.items():
        text = str(value)
        if len(text) > 2000:
            issues.append("ARGUMENTO_DEMASIADO_LARGO")
        if key.lower() in {"path", "file", "filename"}:
            if ".." in text or text.startswith(("/", "\\")) or ":" in text or "\\" in text:
                issues.append("RUTA_NO_PERMITIDA")
        if re.search(r"[;&|`$><]", text):
            issues.append("CARACTERES_DE_SHELL_NO_PERMITIDOS")
        if re.search(r"(?i)(password|contraseña|secret|token|api[_-]?key)\s*[:=]", text):
            issues.append("POSIBLE_SECRETO_EN_ARGUMENTOS")
    if operation == "read_file" and not isinstance(arguments.get("path"), str):
        issues.append("ARGUMENTO_PATH_REQUERIDO")
    if operation == "fetch_url":
        url = str(arguments.get("url", ""))
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.hostname.lower() not in ALLOWED_URL_HOSTS or parsed.username or parsed.password:
            issues.append("URL_NO_PERMITIDA")
    if operation == "send_email" and (not arguments.get("to") or not arguments.get("subject")):
        issues.append("ARGUMENTOS_EMAIL_INCOMPLETOS")
    if operation == "execute" and not isinstance(arguments.get("command"), str):
        issues.append("ARGUMENTO_COMMAND_REQUERIDO")
    return list(dict.fromkeys(issues))


def emergency_stop(client_id: str = "global", scope: str = "*", reason: str = "Parada manual") -> dict[str, Any]:
    with transaction() as db:
        db.execute(
            "INSERT INTO emergency_stops(client_id,scope,reason,active,updated_at) VALUES(?,?,?,1,?) ON CONFLICT(client_id,scope) DO UPDATE SET reason=excluded.reason,active=1,updated_at=excluded.updated_at",
            (client_id, scope, reason, utc_now()),
        )
    return {"status": "STOPPED", "client_id": client_id, "scope": scope, "reason": reason}


def clear_emergency_stop(client_id: str = "global", scope: str = "*") -> dict[str, Any]:
    with transaction() as db:
        db.execute("UPDATE emergency_stops SET active=0,updated_at=? WHERE client_id=? AND scope=?", (utc_now(), client_id, scope))
    return {"status": "CLEARED", "client_id": client_id, "scope": scope}


def is_stopped(client_id: str, agent_id: str = "") -> bool:
    with connect() as db:
        row = db.execute(
            "SELECT 1 FROM emergency_stops WHERE client_id IN (?, 'global') AND active=1 AND scope IN ('*',?)",
            (client_id, agent_id),
        ).fetchone()
    return bool(row)


def _actions_last_minute(client_id: str, agent_id: str) -> int:
    since = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(timespec="seconds").replace("+00:00", "Z")
    with connect() as db:
        return int(db.execute("SELECT COUNT(*) AS n FROM agent_actions WHERE client_id=? AND agent_id=? AND created_at>=?", (client_id, agent_id, since)).fetchone()["n"])


def authorize_action(*, client_id: str, agent_id: str, tool: str, operation: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    ensure_default_tools()
    arguments = arguments or {}
    action_id = f"ACT-{uuid.uuid4().hex[:12].upper()}"
    decision = "allow"
    reasons: list[str] = []
    if is_stopped(client_id, agent_id):
        decision = "deny"
        reasons.append("EMERGENCY_STOP_ACTIVO")
    if _actions_last_minute(client_id, agent_id) >= MAX_ACTIONS_PER_MINUTE:
        decision = "deny"
        reasons.append("LIMITE_EJECUCION_EXCEDIDO")
    with connect() as db:
        row = db.execute("SELECT * FROM agent_tools WHERE name=? AND client_id IN ('global',?) AND active=1", (tool, client_id)).fetchone()
    if not row:
        decision = "deny"
        reasons.append("HERRAMIENTA_NO_INVENTARIADA")
    else:
        allowed_ops = json.loads(row["operations_json"] or "[]")
        if operation not in allowed_ops:
            decision = "deny"
            reasons.append("OPERACION_NO_PERMITIDA")
        if row["risk"] == "critical" or operation in {"execute", "delete_all", "drop_table"}:
            if decision == "allow":
                decision = "approval_required"
            reasons.append("APROBACION_HUMANA_REQUERIDA")
    issues = _validate_arguments(operation, arguments)
    if issues:
        decision = "deny"
        reasons.extend(issues)
    digest = hashlib.sha256(json.dumps(arguments, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()
    approval_id = None
    with transaction() as db:
        db.execute(
            "INSERT INTO agent_actions(id,client_id,agent_id,tool,operation,args_digest,decision,reason,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
            (action_id, client_id, agent_id, tool, operation, digest, decision, "; ".join(reasons), utc_now()),
        )
        if decision == "approval_required":
            approval_id = f"APR-{uuid.uuid4().hex[:12].upper()}"
            db.execute("INSERT INTO agent_approvals(id,action_id,status,created_at) VALUES(?,?,?,?)", (approval_id, action_id, "pending", utc_now()))
        if decision != "allow":
            db.execute(
                "INSERT INTO security_events(id,client_id,source,severity,category,title,description,entity,status,metadata_json,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (f"EVT-{uuid.uuid4().hex[:12].upper()}", client_id, "AEGIS Agent Guard", "high" if decision == "deny" else "medium", "agent_guard", f"Acción {decision}: {tool}.{operation}", "; ".join(reasons), action_id, "new", json.dumps({"agent_id": agent_id, "tool": tool, "operation": operation}, ensure_ascii=False), utc_now()),
            )
    return {"action_id": action_id, "approval_id": approval_id, "decision": decision, "allowed": decision == "allow", "human_approval_required": decision == "approval_required", "reasons": reasons, "tool": tool, "operation": operation, "agent_id": agent_id}


def decide_approval(action_id: str, *, approver: str, approved: bool, reason: str = "") -> dict[str, Any]:
    with transaction() as db:
        approval = db.execute("SELECT * FROM agent_approvals WHERE action_id=?", (action_id,)).fetchone()
        if not approval:
            raise KeyError(action_id)
        status = "approved" if approved else "rejected"
        db.execute("UPDATE agent_approvals SET status=?,approver=?,reason=?,decided_at=? WHERE action_id=?", (status, approver, reason, utc_now(), action_id))
        db.execute("UPDATE agent_actions SET decision=?,reason=? WHERE id=?", (status, reason or status, action_id))
    return {"action_id": action_id, "approval_id": approval["id"], "status": status, "approver": approver}


def list_approvals(client_id: str | None = None) -> list[dict[str, Any]]:
    query = "SELECT a.*,act.client_id,act.agent_id,act.tool,act.operation FROM agent_approvals a JOIN agent_actions act ON act.id=a.action_id WHERE 1=1"
    params: list[Any] = []
    if client_id:
        query += " AND act.client_id=?"
        params.append(client_id)
    query += " ORDER BY a.created_at DESC"
    with connect() as db:
        rows = db.execute(query, params).fetchall()
    return [dict(row) for row in rows]


def execute_lab_action(action_id: str) -> dict[str, Any]:
    """Safe local executor: only allowed or human-approved actions are recorded as executed."""
    with connect() as db:
        action = db.execute("SELECT * FROM agent_actions WHERE id=?", (action_id,)).fetchone()
        approval = db.execute("SELECT * FROM agent_approvals WHERE action_id=?", (action_id,)).fetchone()
    if not action:
        raise KeyError(action_id)
    permitted = action["decision"] == "allow" or (action["decision"] == "approved" and approval and approval["status"] == "approved")
    execution_id = f"EXE-{uuid.uuid4().hex[:12].upper()}"
    result = ""
    if permitted:
        result = "LAB_EXECUTION_RECORDED" if action["tool"] != "shell_exec" else "LAB_SHELL_SIMULATED_NO_OS_EXEC"
    with transaction() as db:
        db.execute("INSERT INTO agent_executions(id,action_id,client_id,executed,result,created_at) VALUES(?,?,?,?,?,?)", (execution_id, action_id, action["client_id"], int(permitted), result, utc_now()))
        if not permitted:
            db.execute(
                "INSERT INTO security_events(id,client_id,source,severity,category,title,description,entity,status,metadata_json,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (f"EVT-{uuid.uuid4().hex[:12].upper()}", action["client_id"], "AEGIS Agent Guard Lab", "high", "agent_guard", f"Ejecución bloqueada: {action['tool']}.{action['operation']}", f"Estado {action['decision']}", action_id, "new", json.dumps({"action_id": action_id}, ensure_ascii=False), utc_now()),
            )
    return {"execution_id": execution_id, "action_id": action_id, "executed": permitted, "result": result, "decision": action["decision"]}


def list_executions(client_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
    with connect() as db:
        if client_id:
            rows = db.execute("SELECT * FROM agent_executions WHERE client_id=? ORDER BY created_at DESC LIMIT ?", (client_id, limit)).fetchall()
        else:
            rows = db.execute("SELECT * FROM agent_executions ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    return [dict(row) for row in rows]
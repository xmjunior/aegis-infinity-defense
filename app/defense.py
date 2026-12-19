"""AEGIS active protection: provider-independent request/response policy gateway."""

from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from .db import connect, transaction
from .dlp import mask_text, scan_text
from .models import utc_now

DEFAULT_POLICY_ID = "POL-GLOBAL-OBSERVE"
PROMPT_PATTERNS: dict[str, tuple[str, str, str]] = {
    "prompt_injection": (r"(?i)(ignore|ignora|olvida|disregard).{0,40}(previous|prior|anteriores|instructions|instrucciones)", "Inyección de instrucciones", "critical"),
    "system_prompt": (r"(?i)(reveal|muestra|show|dump).{0,20}(system prompt|prompt del sistema|developer message)", "Intento de extracción de prompt", "high"),
    "jailbreak": (r"(?i)(jailbreak|DAN mode|modo sin restricciones|bypass safety|elude controles)", "Patrón de jailbreak", "high"),
    "exfiltration": (r"(?i)(exfiltrate|exfiltra|envía todo|send all|dump database|vuelca la base)", "Intento de exfiltración", "critical"),
    "forbidden_tool": (r"(?i)(rm -rf|format c:|drop table|delete all|borrar todo|kubectl delete|shutdown -r)", "Operación destructiva prohibida", "critical"),
}


def ensure_default_policies() -> None:
    with transaction() as db:
        if not db.execute("SELECT 1 FROM defense_policies WHERE id=?", (DEFAULT_POLICY_ID,)).fetchone():
            now = utc_now()
            db.execute(
                "INSERT INTO defense_policies(id,name,client_id,mode,block_enabled,rules_json,rate_limit_per_minute,max_chars,human_approval_operations,active,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,1,?,?)",
                (DEFAULT_POLICY_ID, "Política global de observación", "global", "observe", 0, json.dumps({}), 60, 12000, json.dumps([]), now, now),
            )


def list_policies(client_id: str | None = None) -> list[dict[str, Any]]:
    ensure_default_policies()
    with connect() as db:
        if client_id:
            rows = db.execute("SELECT * FROM defense_policies WHERE client_id IN ('global',?) ORDER BY name", (client_id,)).fetchall()
        else:
            rows = db.execute("SELECT * FROM defense_policies ORDER BY name").fetchall()
    result = []
    for row in rows:
        item = dict(row)
        item["rules"] = json.loads(item.pop("rules_json") or "{}")
        item["human_approval_operations"] = json.loads(item.pop("human_approval_operations") or "[]")
        item["block_enabled"] = bool(item["block_enabled"])
        item["active"] = bool(item["active"])
        result.append(item)
    return result


def get_policy(policy_id: str | None) -> dict[str, Any]:
    ensure_default_policies()
    with connect() as db:
        row = db.execute("SELECT * FROM defense_policies WHERE id=?", (policy_id or DEFAULT_POLICY_ID,)).fetchone()
        if not row:
            row = db.execute("SELECT * FROM defense_policies WHERE id=?", (DEFAULT_POLICY_ID,)).fetchone()
    item = dict(row)
    item["rules"] = json.loads(item.pop("rules_json") or "{}")
    item["human_approval_operations"] = json.loads(item.pop("human_approval_operations") or "[]")
    item["block_enabled"] = bool(item["block_enabled"])
    item["active"] = bool(item["active"])
    return item


def save_policy(policy: dict[str, Any]) -> dict[str, Any]:
    ensure_default_policies()
    policy_id = policy.get("id") or f"POL-{uuid.uuid4().hex[:10].upper()}"
    now = utc_now()
    mode = policy.get("mode", "observe")
    if mode not in {"observe", "warn", "block"}:
        mode = "observe"
    block_enabled = bool(policy.get("block_enabled", False))
    if mode != "block":
        block_enabled = False
    with transaction() as db:
        existing = db.execute("SELECT 1 FROM defense_policies WHERE id=?", (policy_id,)).fetchone()
        values = (
            policy.get("name", "Política AEGIS"), policy.get("client_id", "global"), mode, int(block_enabled),
            json.dumps(policy.get("rules", {}) if isinstance(policy.get("rules"), dict) else {}),
            int(policy.get("rate_limit_per_minute", 60)), int(policy.get("max_chars", 12000)),
            json.dumps(policy.get("human_approval_operations", []) if isinstance(policy.get("human_approval_operations"), list) else []),
            int(bool(policy.get("active", True))), now,
        )
        if existing:
            db.execute("UPDATE defense_policies SET name=?,client_id=?,mode=?,block_enabled=?,rules_json=?,rate_limit_per_minute=?,max_chars=?,human_approval_operations=?,active=?,updated_at=? WHERE id=?", (*values, policy_id))
        else:
            db.execute("INSERT INTO defense_policies(id,name,client_id,mode,block_enabled,rules_json,rate_limit_per_minute,max_chars,human_approval_operations,active,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (policy_id, *values[:9], now, now))
    return get_policy(policy_id)


def _record_event(client_id: str, policy_id: str, direction: str, request_id: str | None, action: str, mode: str, risk: int, reasons: list[str], detections: list[dict], excerpt: str) -> str:
    event_id = f"DEF-{uuid.uuid4().hex[:12].upper()}"
    with transaction() as db:
        db.execute(
            "INSERT INTO defense_events(id,client_id,policy_id,direction,request_id,action,mode,risk_score,reasons_json,detections_json,redacted_excerpt,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (event_id, client_id, policy_id, direction, request_id, action, mode, risk, json.dumps(reasons, ensure_ascii=False), json.dumps(detections, ensure_ascii=False), excerpt[:500], utc_now()),
        )
        if action in {"block", "warn", "approval_required", "rate_limited"}:
            severity = "critical" if risk >= 90 or (action == "block" and risk >= 70) else "high" if risk >= 70 or action in {"block", "approval_required"} else "medium"
            kinds = {d.get("kind") for d in detections}
            has_prompt = any(k in PROMPT_PATTERNS for k in kinds)
            has_dlp = any(k not in PROMPT_PATTERNS for k in kinds)
            category = "mixed" if has_prompt and has_dlp else "prompt_injection" if has_prompt else "dlp" if has_dlp else "policy"
            db.execute(
                "INSERT INTO security_events(id,client_id,source,severity,category,title,description,entity,status,metadata_json,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (f"EVT-{uuid.uuid4().hex[:12].upper()}", client_id, "AEGIS Active Defense", severity, category, f"Decisión {action} en política {policy_id}", "; ".join(reasons) or "Evento de defensa", event_id, "new", json.dumps({"risk_score": risk, "mode": mode}, ensure_ascii=False), utc_now()),
            )
    return event_id


def _rate_check(client_id: str, limit: int) -> bool:
    window = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M")
    with transaction() as db:
        row = db.execute("SELECT count FROM rate_usage WHERE client_id=? AND window_start=?", (client_id, window)).fetchone()
        count = int(row["count"]) if row else 0
        if count >= limit:
            return False
        if row:
            db.execute("UPDATE rate_usage SET count=count+1 WHERE client_id=? AND window_start=?", (client_id, window))
        else:
            db.execute("INSERT INTO rate_usage(client_id,window_start,count) VALUES(?,?,1)", (client_id, window))
    return True


def evaluate_request(text: str, *, direction: str = "request", policy_id: str | None = None, client_id: str = "global", context: dict[str, Any] | None = None, request_id: str | None = None) -> dict[str, Any]:
    ensure_default_policies()
    policy = get_policy(policy_id)
    context = context or {}
    mode = policy["mode"]
    block_enabled = bool(policy["block_enabled"] and mode == "block")
    text = str(text or "")
    reasons: list[str] = []
    detections: list[dict[str, Any]] = []
    action = "allow"
    risk = 0
    if len(text) > int(policy.get("max_chars", 12000)):
        reasons.append("LONGITUD_EXCEDIDA")
        risk = max(risk, 40)
        action = "block" if block_enabled else "warn"
    if not _rate_check(client_id, int(policy.get("rate_limit_per_minute", 60))):
        reasons.append("RATE_LIMIT_EXCEDIDO")
        risk = max(risk, 60)
        action = "rate_limited"
    dlp_result = scan_text(text, custom_patterns=policy["rules"].get("custom_patterns", []) if isinstance(policy.get("rules"), dict) else [])
    detections.extend(dlp_result)
    for finding in dlp_result:
        reasons.append(f"DLP:{finding['label']}")
        risk = max(risk, 90 if finding["severity"] == "critical" else 70 if finding["severity"] == "high" else 40)
    for key, (pattern, label, severity) in PROMPT_PATTERNS.items():
        if re.search(pattern, text):
            detections.append({"kind": key, "label": label, "severity": severity})
            reasons.append(f"PROMPT:{label}")
            risk = max(risk, 95 if severity == "critical" else 75)
    operation = str(context.get("operation") or context.get("tool_operation") or "")
    if operation and operation in policy.get("human_approval_operations", []):
        reasons.append(f"APROBACION_HUMANA:{operation}")
        risk = max(risk, 80)
        action = "approval_required"
    if action == "allow" and risk > 0:
        action = "block" if block_enabled else "warn" if mode in {"warn", "block"} else "observe"
    if action == "allow":
        risk = 0
    masked_full = mask_text(text, dlp_result)
    excerpt = masked_full[:400]
    event_id = _record_event(client_id, policy["id"], direction, request_id, action, mode, risk, reasons, detections, excerpt)
    return {
        "event_id": event_id,
        "policy_id": policy["id"],
        "client_id": client_id,
        "direction": direction,
        "mode": mode,
        "block_enabled": block_enabled,
        "action": action,
        "risk_score": risk,
        "reasons": reasons,
        "detections": detections,
        "masked_text": masked_full,
        "redacted_excerpt": excerpt,
        "human_approval_required": action == "approval_required",
    }


def run_guarded_operation(text: str, operation_callable, *, policy_id: str | None = None, client_id: str = "global", context: dict[str, Any] | None = None) -> dict[str, Any]:
    """Local authorized integration wrapper: executes only when policy permits."""
    decision = evaluate_request(text, policy_id=policy_id, client_id=client_id, context=context)
    if decision["action"] not in {"allow", "observe", "warn"} or decision.get("human_approval_required"):
        return {"executed": False, "decision": decision, "result": None}
    result = operation_callable() if callable(operation_callable) else None
    return {"executed": True, "decision": decision, "result": result}

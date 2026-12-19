"""AEGIS SOC: security events, deduplicated correlation, incidents and response."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from .db import connect, transaction
from .models import utc_now

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _backfill_incident_events(db) -> None:
    rows = db.execute("SELECT id,event_ids_json FROM incidents").fetchall()
    for row in rows:
        try:
            event_ids = json.loads(row["event_ids_json"] or "[]")
        except (TypeError, ValueError):
            event_ids = []
        for event_id in event_ids:
            db.execute("INSERT OR IGNORE INTO incident_events(incident_id,event_id) VALUES(?,?)", (row["id"], str(event_id)))


def list_events(client_id: str | None = None, limit: int = 100, category: str | None = None, severity: str | None = None) -> list[dict[str, Any]]:
    query = "SELECT * FROM security_events WHERE 1=1"
    params: list[Any] = []
    if client_id:
        query += " AND client_id=?"
        params.append(client_id)
    if category:
        query += " AND category=?"
        params.append(category)
    if severity:
        query += " AND severity=?"
        params.append(severity)
    query += " ORDER BY created_at DESC LIMIT ?"
    params.append(max(1, min(1000, int(limit))))
    with connect() as db:
        rows = db.execute(query, params).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        item["metadata"] = json.loads(item.pop("metadata_json") or "{}")
        result.append(item)
    return result


def create_incident(*, client_id: str, title: str, severity: str, summary: str, event_ids: list[str] | None = None, priority: str | None = None) -> dict[str, Any]:
    incident_id = f"INC-{uuid.uuid4().hex[:12].upper()}"
    now = utc_now()
    priority = priority or ("P1" if severity in {"critical", "high"} else "P2")
    with transaction() as db:
        _backfill_incident_events(db)
        db.execute(
            "INSERT INTO incidents(id,client_id,title,severity,status,priority,summary,event_ids_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (incident_id, client_id, title, severity, "open", priority, summary, json.dumps(event_ids or []), now, now),
        )
        for event_id in event_ids or []:
            db.execute("INSERT OR IGNORE INTO incident_events(incident_id,event_id) VALUES(?,?)", (incident_id, str(event_id)))
        db.execute("INSERT INTO incident_timeline(incident_id,at,actor,action,detail_json) VALUES(?,?,?,?,?)", (incident_id, now, "AEGIS SOC", "created", json.dumps({"event_ids": event_ids or []})))
    return get_incident(incident_id)


def get_incident(incident_id: str) -> dict[str, Any]:
    with connect() as db:
        row = db.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if not row:
            raise KeyError(incident_id)
        timeline = db.execute("SELECT * FROM incident_timeline WHERE incident_id=? ORDER BY id", (incident_id,)).fetchall()
    item = dict(row)
    item["event_ids"] = json.loads(item.pop("event_ids_json") or "[]")
    item["timeline"] = [dict(entry) | {"detail": json.loads(entry["detail_json"] or "{}")} for entry in timeline]
    for entry in item["timeline"]:
        entry.pop("detail_json", None)
    return item


def list_incidents(client_id: str | None = None) -> list[dict[str, Any]]:
    with connect() as db:
        if client_id:
            rows = db.execute("SELECT * FROM incidents WHERE client_id=? ORDER BY created_at DESC", (client_id,)).fetchall()
        else:
            rows = db.execute("SELECT * FROM incidents ORDER BY created_at DESC").fetchall()
    result = []
    for row in rows:
        item = dict(row)
        item["event_ids"] = json.loads(item.pop("event_ids_json") or "[]")
        result.append(item)
    return result


def update_incident(incident_id: str, *, status: str, actor: str = "analyst") -> dict[str, Any]:
    if status not in {"open", "investigating", "contained", "resolved", "closed"}:
        raise ValueError("INVALID_STATUS")
    with transaction() as db:
        if not db.execute("SELECT 1 FROM incidents WHERE id=?", (incident_id,)).fetchone():
            raise KeyError(incident_id)
        db.execute("UPDATE incidents SET status=?,updated_at=? WHERE id=?", (status, utc_now(), incident_id))
        db.execute("INSERT INTO incident_timeline(incident_id,at,actor,action,detail_json) VALUES(?,?,?,?,?)", (incident_id, utc_now(), actor, "status_changed", json.dumps({"status": status})))
    return get_incident(incident_id)


def correlate_events(client_id: str = "global", window_minutes: int = 10) -> list[dict[str, Any]]:
    since = (datetime.now(timezone.utc) - timedelta(minutes=window_minutes)).isoformat(timespec="seconds").replace("+00:00", "Z")
    with transaction() as db:
        _backfill_incident_events(db)
        rows = db.execute(
            "SELECT e.* FROM security_events e WHERE e.client_id=? AND e.created_at>=? AND e.status='new' AND NOT EXISTS (SELECT 1 FROM incident_events ie WHERE ie.event_id=e.id) ORDER BY e.created_at",
            (client_id, since),
        ).fetchall()
    groups: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        item = dict(row)
        groups.setdefault(item["category"], []).append(item)
    created: list[dict[str, Any]] = []
    for category, items in groups.items():
        severe = any(item["severity"] in {"critical", "high"} for item in items)
        if len(items) >= 3 or severe:
            incident = create_incident(
                client_id=client_id,
                title=f"Correlación {category}: {len(items)} evento(s)",
                severity="critical" if any(item["severity"] == "critical" for item in items) else "high" if severe else "medium",
                summary=f"Correlación automática de {len(items)} eventos de categoría {category} en {window_minutes} minutos.",
                event_ids=[item["id"] for item in items],
            )
            created.append(incident)
    return created


def soc_summary(client_id: str | None = None) -> dict[str, Any]:
    events = list_events(client_id=client_id, limit=500)
    incidents = list_incidents(client_id=client_id)
    by_severity = {key: sum(1 for event in events if event["severity"] == key) for key in ("critical", "high", "medium", "low", "info")}
    return {
        "events_total": len(events),
        "incidents_total": len(incidents),
        "open_incidents": sum(1 for item in incidents if item["status"] in {"open", "investigating"}),
        "by_severity": by_severity,
        "latest_events": events[:10],
        "latest_incidents": incidents[:10],
        "generated_at": utc_now(),
    }
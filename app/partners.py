"""Distributor, partner and white-label capabilities."""

from __future__ import annotations

import json
from typing import Any

from .db import connect, transaction
from .models import utc_now

DEFAULT_BRANDING = {
    "brand_name": "Mario Belmonte Consulting Group",
    "product_name": "AEGIS INFINITY DEFENSE ENTERPRISE",
    "tagline": "Auditoría defensiva y gobernanza de IA",
    "primary_color": "#0ea5e9",
    "footer_text": "Mario Belmonte Consulting Group · Enterprise Edition",
}


def get_branding() -> dict[str, Any]:
    with connect() as db:
        row = db.execute("SELECT value FROM settings WHERE key='branding'").fetchone()
    if not row:
        return dict(DEFAULT_BRANDING)
    try:
        data = json.loads(row["value"])
        return {**DEFAULT_BRANDING, **data}
    except (TypeError, ValueError):
        return dict(DEFAULT_BRANDING)


def save_branding(values: dict[str, Any]) -> dict[str, Any]:
    merged = {**get_branding(), **{k: str(v)[:200] for k, v in values.items() if k in DEFAULT_BRANDING}}
    with transaction() as db:
        db.execute(
            "INSERT INTO settings(key,value,updated_at) VALUES('branding',?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at",
            (json.dumps(merged, ensure_ascii=False, sort_keys=True), utc_now()),
        )
    return merged


def partner_portfolio() -> dict[str, Any]:
    with connect() as db:
        clients = db.execute("SELECT * FROM clients WHERE active=1 ORDER BY name").fetchall()
        portfolio = []
        for client in clients:
            projects = db.execute("SELECT COUNT(*) n FROM projects WHERE client_id=? AND active=1", (client["id"],)).fetchone()["n"]
            latest = db.execute(
                "SELECT e.* FROM evaluations e JOIN projects p ON p.id=e.project_id WHERE p.client_id=? ORDER BY e.performed_at DESC LIMIT 1",
                (client["id"],),
            ).fetchone()
            open_findings = db.execute(
                "SELECT COUNT(*) n FROM findings f JOIN evaluations e ON e.id=f.evaluation_id JOIN projects p ON p.id=e.project_id WHERE p.client_id=? AND f.status='open'",
                (client["id"],),
            ).fetchone()["n"]
            critical = db.execute(
                "SELECT COUNT(*) n FROM findings f JOIN evaluations e ON e.id=f.evaluation_id JOIN projects p ON p.id=e.project_id WHERE p.client_id=? AND f.severity='critical' AND f.status='open'",
                (client["id"],),
            ).fetchone()["n"]
            portfolio.append({
                "client_id": client["id"],
                "client_name": client["name"],
                "sector": client["sector"],
                "projects": projects,
                "latest_evaluation": latest["id"] if latest else None,
                "latest_score": latest["score"] if latest else None,
                "latest_grade": latest["grade"] if latest else None,
                "open_findings": open_findings,
                "open_critical": critical,
            })
    return {"schema": "aegis-partner-portfolio/1", "generated_at": utc_now(), "portfolio": portfolio}

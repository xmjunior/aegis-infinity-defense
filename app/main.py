from __future__ import annotations

import json
import shutil
import uuid
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from pydantic import BaseModel

from .config import APP_RELEASE, APP_VERSION, BACKUP_DIR, DEPLOYMENT_MODE, EVIDENCE_DIR, EXPORT_DIR, REPORT_DIR, WEB_DIR
from . import licensing as license_service
from .db import backup_database, connect, init_db, log_action, restore_database, transaction
from .engine import EvaluationEngine, digest_payload
from .evidence import create_manifest, evidence_pack, tamper_check, verify_manifest, write_manifest
from .i18n import TRANSLATIONS
from .models import AIInventory, Client, ComparisonResult, EvaluationRequest, Finding, Module, Project, utc_now
from .monitor import compare_evaluations
from .partners import get_branding, partner_portfolio, save_branding
from .remediation import remediation_plan
from .reports import generate_all
from .sectors import get_sector_profile, list_sector_profiles
from .trust_index import CONTROL_CATALOG_VERSION, METHODOLOGY_VERSION
from . import agent_guard as agent_guard_service
from . import auth as auth_service
from . import defense as defense_service
from . import dlp as dlp_service
from . import soc as soc_service


app = FastAPI(
    title="AEGIS INFINITY DEFENSE ENTERPRISE",
    version="2.0.1",
    dependencies=[Depends(auth_service.current_user)],
)
init_db()
from .seed import seed_if_empty  # noqa: E402
seed_if_empty()
auth_service.ensure_default_users()
defense_service.ensure_default_policies()
agent_guard_service.ensure_default_tools()


@app.middleware("http")
async def auth_middleware(request: Request, call_next):
    path = request.url.path
    if auth_service.auth_required() and path.startswith("/api/") and path not in {"/api/auth/login", "/api/auth/me"} and not path.startswith("/api/i18n/"):
        token = request.headers.get("X-AEGIS-Token")
        authorization = request.headers.get("Authorization", "")
        if not token and authorization.lower().startswith("bearer "):
            token = authorization[7:].strip()
        if not auth_service.user_from_token(token):
            return JSONResponse({"detail": "AUTH_REQUIRED"}, status_code=401)
    return await call_next(request)


@app.get("/", include_in_schema=False)
def index() -> Response:
    return Response(content=(WEB_DIR / "index.html").read_bytes(), media_type="text/html; charset=utf-8")


@app.get("/assets/{filename}", include_in_schema=False)
def asset(filename: str) -> Response:
    safe = Path(filename).name
    target = (WEB_DIR / safe).resolve()
    if target.parent != WEB_DIR.resolve() or not target.is_file():
        raise HTTPException(status_code=404, detail="Asset not found")
    media = "text/css; charset=utf-8" if safe.endswith(".css") else "application/javascript; charset=utf-8" if safe.endswith(".js") else "application/octet-stream"
    return Response(content=target.read_bytes(), media_type=media)


@app.get("/health")
def health() -> dict[str, Any]:
    with connect() as db:
        counts = {
            table: db.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
            for table in ("clients", "projects", "inventory", "evaluations", "findings")
        }
    return {
        "status": "ok",
        "service": "AEGIS INFINITY DEFENSE ENTERPRISE",
        "version": "2.0.0",
        "release": APP_RELEASE,
        "app_version": APP_VERSION,
        "deployment_mode": DEPLOYMENT_MODE,
        "license_edition": license_service.get_active_license().get("edition"),
        "methodology_version": METHODOLOGY_VERSION,
        "control_catalog_version": CONTROL_CATALOG_VERSION,
        "counts": counts,
    }


@app.get("/api/i18n/{language}")
def translations(language: str) -> dict[str, str]:
    if language not in TRANSLATIONS:
        raise HTTPException(status_code=404, detail="Language not supported")
    return TRANSLATIONS[language]


@app.get("/api/dashboard")
def dashboard(user: dict[str, Any] = Depends(auth_service.current_user)) -> dict[str, Any]:
    client_filter = auth_service.effective_client_id(user)
    with connect() as db:
        if client_filter:
            clients = db.execute("SELECT * FROM clients WHERE active=1 AND id=? ORDER BY name", (client_filter,)).fetchall()
            projects = db.execute("SELECT p.*, c.name AS client_name FROM projects p JOIN clients c ON c.id=p.client_id WHERE p.active=1 AND p.client_id=? ORDER BY p.created_at", (client_filter,)).fetchall()
            evaluations = db.execute("SELECT e.* FROM evaluations e JOIN projects p ON p.id=e.project_id WHERE p.client_id=? ORDER BY e.performed_at DESC LIMIT 100", (client_filter,)).fetchall()
            severity_rows = db.execute("SELECT f.severity, COUNT(*) AS n FROM findings f JOIN evaluations e ON e.id=f.evaluation_id JOIN projects p ON p.id=e.project_id WHERE p.client_id=? GROUP BY f.severity", (client_filter,)).fetchall()
            open_count = db.execute("SELECT COUNT(*) AS n FROM findings f JOIN evaluations e ON e.id=f.evaluation_id JOIN projects p ON p.id=e.project_id WHERE f.status='open' AND p.client_id=?", (client_filter,)).fetchone()["n"]
            top = db.execute("""SELECT f.id,f.title,f.severity,f.status,f.system,f.control,e.project_id,p.client_id,c.name AS client_name FROM findings f JOIN evaluations e ON e.id=f.evaluation_id JOIN projects p ON p.id=e.project_id JOIN clients c ON c.id=p.client_id WHERE p.client_id=? ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,e.performed_at DESC LIMIT 10""", (client_filter,)).fetchall()
            matrix_rows = db.execute("SELECT f.id, f.likelihood, f.impact_level FROM findings f JOIN evaluations e ON e.id=f.evaluation_id JOIN projects p ON p.id=e.project_id WHERE f.status!='false_positive' AND p.client_id=?", (client_filter,)).fetchall()
        else:
            clients = db.execute("SELECT * FROM clients WHERE active=1 ORDER BY name").fetchall()
            projects = db.execute("SELECT p.*, c.name AS client_name FROM projects p JOIN clients c ON c.id=p.client_id WHERE p.active=1 ORDER BY p.created_at").fetchall()
            evaluations = db.execute("SELECT * FROM evaluations ORDER BY performed_at DESC LIMIT 100").fetchall()
            severity_rows = db.execute("SELECT severity, COUNT(*) AS n FROM findings GROUP BY severity").fetchall()
            open_count = db.execute("SELECT COUNT(*) AS n FROM findings WHERE status='open'").fetchone()["n"]
            top = db.execute("""SELECT f.id,f.title,f.severity,f.status,f.system,f.control,e.project_id,p.client_id,c.name AS client_name FROM findings f JOIN evaluations e ON e.id=f.evaluation_id JOIN projects p ON p.id=e.project_id JOIN clients c ON c.id=p.client_id ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,e.performed_at DESC LIMIT 10""").fetchall()
            matrix_rows = db.execute("SELECT id, likelihood, impact_level FROM findings WHERE status!='false_positive'").fetchall()
        trust_values = []
        for row in evaluations:
            try:
                summary = json.loads(row["summary"])
                value = summary.get("trust_index", {}).get("index")
                if isinstance(value, int):
                    trust_values.append(value)
            except (TypeError, ValueError):
                pass
    severity = {row["severity"]: row["n"] for row in severity_rows}
    risk_matrix: dict[str, dict[str, Any]] = {}
    for row in matrix_rows:
        key = f"{row['likelihood']}-{row['impact_level']}"
        risk_matrix.setdefault(key, {"count": 0, "finding_ids": []})
        risk_matrix[key]["count"] += 1
        risk_matrix[key]["finding_ids"].append(row["id"])
    return {
        "clients": [dict(row) for row in clients],
        "projects": [dict(row) for row in projects],
        "evaluations": [dict(row) for row in evaluations],
        "severity": severity,
        "risk_matrix": risk_matrix,
        "open_findings_count": open_count,
        "avg_trust_index": int(round(sum(trust_values) / len(trust_values))) if trust_values else 0,
        "top_findings": [dict(row) for row in top],
        "generated_at": utc_now(),
    }


@app.get("/api/clients")
def list_clients(user: dict[str, Any] = Depends(auth_service.current_user)) -> list[dict[str, Any]]:
    client_filter = auth_service.effective_client_id(user)
    with connect() as db:
        if client_filter:
            rows = db.execute("SELECT * FROM clients WHERE id=? ORDER BY name", (client_filter,)).fetchall()
        else:
            rows = db.execute("SELECT * FROM clients ORDER BY name").fetchall()
    return [dict(row) for row in rows]


@app.post("/api/clients", status_code=201)
def create_client(client: Client, user: dict[str, Any] = Depends(auth_service.require_admin)) -> dict[str, Any]:
    with transaction() as db:
        active_count = db.execute("SELECT COUNT(*) AS n FROM clients WHERE active=1").fetchone()["n"]
        license_service.enforce_quota("clients", int(active_count))
        if db.execute("SELECT 1 FROM clients WHERE name=?", (client.name,)).fetchone():
            raise HTTPException(status_code=409, detail="Client already exists")
        db.execute(
            "INSERT INTO clients(id,name,sector,country,contact,data_residency,created_at,active,notes) VALUES(?,?,?,?,?,?,?,?,?)",
            (client.id, client.name, client.sector, client.country, client.contact, client.data_residency, client.created_at, int(client.active), client.notes),
        )
        log_action(db, user["username"], "create", "client", {"id": client.id})
    return client.model_dump()


@app.get("/api/clients/{client_id}")
def get_client(client_id: str, user: dict[str, Any] = Depends(auth_service.current_user)) -> dict[str, Any]:
    auth_service.ensure_client_access(user, client_id)
    with connect() as db:
        row = db.execute("SELECT * FROM clients WHERE id=?", (client_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Client not found")
        projects = db.execute("SELECT * FROM projects WHERE client_id=? ORDER BY name", (client_id,)).fetchall()
    result = dict(row)
    result["projects"] = [dict(project) for project in projects]
    return result


@app.delete("/api/clients/{client_id}")
def deactivate_client(client_id: str, user: dict[str, Any] = Depends(auth_service.require_admin)) -> dict[str, Any]:
    with transaction() as db:
        if not db.execute("SELECT 1 FROM clients WHERE id=?", (client_id,)).fetchone():
            raise HTTPException(status_code=404, detail="Client not found")
        db.execute("UPDATE clients SET active=0 WHERE id=?", (client_id,))
        log_action(db, user["username"], "deactivate", "client", {"id": client_id})
    return {"status": "deactivated", "id": client_id}


@app.get("/api/projects")
def list_projects(client_id: str | None = None, user: dict[str, Any] = Depends(auth_service.current_user)) -> list[dict[str, Any]]:
    scoped = auth_service.effective_client_id(user, client_id)
    with connect() as db:
        if scoped:
            rows = db.execute(
                "SELECT p.*,c.name AS client_name FROM projects p JOIN clients c ON c.id=p.client_id WHERE p.client_id=? ORDER BY p.name",
                (scoped,),
            ).fetchall()
        else:
            rows = db.execute(
                "SELECT p.*,c.name AS client_name FROM projects p JOIN clients c ON c.id=p.client_id ORDER BY p.name"
            ).fetchall()
    return [dict(row) for row in rows]


@app.post("/api/projects", status_code=201)
def create_project(project: Project, user: dict[str, Any] = Depends(auth_service.current_user)) -> dict[str, Any]:
    if not auth_service.has_permission(user, "write"):
        raise HTTPException(status_code=403, detail="PERMISO_INSUFICIENTE")
    auth_service.ensure_client_access(user, project.client_id)
    with transaction() as db:
        active_count = db.execute("SELECT COUNT(*) AS n FROM projects WHERE active=1").fetchone()["n"]
        license_service.enforce_quota("projects", int(active_count))
        if not db.execute("SELECT 1 FROM clients WHERE id=?", (project.client_id,)).fetchone():
            raise HTTPException(status_code=404, detail="Client not found")
        if db.execute("SELECT 1 FROM projects WHERE client_id=? AND name=?", (project.client_id, project.name)).fetchone():
            raise HTTPException(status_code=409, detail="Project already exists")
        db.execute(
            "INSERT INTO projects(id,client_id,name,scope,owner,environment,created_at,active) VALUES(?,?,?,?,?,?,?,?)",
            (project.id, project.client_id, project.name, project.scope, project.owner, project.environment, project.created_at, int(project.active)),
        )
        log_action(db, user["username"], "create", "project", {"id": project.id})
    return project.model_dump()


@app.get("/api/inventory")
def list_inventory(project_id: str | None = None, user: dict[str, Any] = Depends(auth_service.current_user)) -> list[dict[str, Any]]:
    client_filter = auth_service.effective_client_id(user)
    with connect() as db:
        if project_id:
            project = db.execute("SELECT client_id FROM projects WHERE id=?", (project_id,)).fetchone()
            if not project:
                raise HTTPException(status_code=404, detail="Project not found")
            auth_service.ensure_client_access(user, project["client_id"])
            rows = db.execute("SELECT * FROM inventory WHERE project_id=? ORDER BY system", (project_id,)).fetchall()
        elif client_filter:
            rows = db.execute("SELECT i.* FROM inventory i JOIN projects p ON p.id=i.project_id WHERE p.client_id=? ORDER BY i.system", (client_filter,)).fetchall()
        else:
            rows = db.execute("SELECT * FROM inventory ORDER BY system").fetchall()
    result = []
    for row in rows:
        item = dict(row)
        item["tools"] = json.loads(item["tools"])
        item["data_stores"] = json.loads(item["data_stores"])
        item["integrations"] = json.loads(item["integrations"])
        result.append(item)
    return result


@app.post("/api/inventory", status_code=201)
def create_inventory(inventory: AIInventory, user: dict[str, Any] = Depends(auth_service.current_user)) -> dict[str, Any]:
    if not auth_service.has_permission(user, "write"):
        raise HTTPException(status_code=403, detail="PERMISO_INSUFICIENTE")
    with transaction() as db:
        project = db.execute("SELECT client_id FROM projects WHERE id=?", (inventory.project_id,)).fetchone()
        if not project:
            raise HTTPException(status_code=404, detail="Project not found")
        auth_service.ensure_client_access(user, project["client_id"])
        db.execute(
            "INSERT INTO inventory(id,project_id,system,version,model,provider,tools,data_stores,integrations,owner,environment,criticality,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                inventory.id, inventory.project_id, inventory.system, inventory.version, inventory.model, inventory.provider,
                json.dumps(inventory.tools), json.dumps(inventory.data_stores), json.dumps(inventory.integrations),
                inventory.owner, inventory.environment, inventory.criticality, inventory.created_at,
            ),
        )
        log_action(db, user["username"], "create", "inventory", {"id": inventory.id})
    return inventory.model_dump()


@app.post("/api/evaluations", status_code=201)
def create_evaluation(request: EvaluationRequest, user: dict[str, Any] = Depends(auth_service.current_user)) -> dict[str, Any]:
    if not auth_service.has_permission(user, "evaluate"):
        raise HTTPException(status_code=403, detail="PERMISO_INSUFICIENTE")
    with connect() as db:
        project = db.execute(
            "SELECT p.*,c.name AS client_name,c.sector FROM projects p JOIN clients c ON c.id=p.client_id WHERE p.id=?",
            (request.project_id,),
        ).fetchone()
        if not project:
            raise HTTPException(status_code=404, detail="Project not found")
        auth_service.ensure_client_access(user, project["client_id"])
    engine = EvaluationEngine(request.language)
    findings, score, summary = engine.evaluate(
        request.payload,
        module=request.module,
        system=request.system,
        sector_profile=request.sector_profile,
    )
    evaluation_id = f"AE-{uuid.uuid4().hex[:12].upper()}"
    for finding in findings:
        finding.id = f"{finding.id}-{evaluation_id[-6:]}"
    input_digest = digest_payload(request.payload)
    performed_at = utc_now()
    manifest_path, manifest = evidence_pack(
        evaluation_id,
        EVIDENCE_DIR,
        {
            "schema": "aegis-evidence/2",
            "evidence_id": evaluation_id,
            "methodology_version": METHODOLOGY_VERSION,
            "control_catalog_version": CONTROL_CATALOG_VERSION,
            "sector_profile": request.sector_profile,
            "scope": request.system,
            "evaluated_at": performed_at,
            "input_digest": input_digest,
            "result_digest": digest_payload({"findings": [f.model_dump() for f in findings], "score": score.model_dump()}),
            "reproducible_command": f"POST /api/evaluations project_id={request.project_id} module={request.module.value}",
            "payload": request.payload,
            "findings": [f.model_dump() for f in findings],
        },
    )
    with transaction() as db:
        db.execute(
            """INSERT INTO evaluations(id,project_id,system,module,performed_at,input_digest,score,grade,coverage,weighted_risk,critical,high,medium,low,info,summary,evidence_path,manifest_path)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                evaluation_id, request.project_id, request.system, request.module.value, performed_at, input_digest,
                score.score, score.grade, score.coverage, score.weighted_risk, score.critical, score.high,
                score.medium, score.low, score.info, json.dumps(summary, ensure_ascii=False, sort_keys=True),
                str(manifest_path), str(manifest_path),
            ),
        )
        for finding in findings:
            db.execute(
                """INSERT INTO findings(id,evaluation_id,module,title,description,system,scope,evidence,severity,confidence,control,impact,recommendation,status,likelihood,impact_level,priority,owner_suggestion,effort_estimate,acceptance_criteria,revalidation_procedure,created_at,updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    finding.id, evaluation_id, finding.module.value, finding.title, finding.description, finding.system,
                    finding.scope, finding.evidence, finding.severity.value, finding.confidence.value, finding.control,
                    finding.impact, finding.recommendation, finding.status, finding.likelihood, finding.impact_level,
                    finding.priority, finding.owner_suggestion, finding.effort_estimate, finding.acceptance_criteria,
                    finding.revalidation_procedure, finding.created_at, finding.updated_at,
                ),
            )
        db.execute(
            "INSERT INTO manifests(id,evaluation_id,created_at,algorithm,files,total_bytes,verified) VALUES(?,?,?,?,?,?,1)",
            (manifest.manifest_id, evaluation_id, manifest.created_at, manifest.algorithm, json.dumps(manifest.files, sort_keys=True), manifest.total_bytes),
        )
        log_action(db, user["username"], "create", "evaluation", {"id": evaluation_id, "module": request.module.value})
    return {
        "id": evaluation_id,
        "project_id": request.project_id,
        "system": request.system,
        "module": request.module.value,
        "performed_at": performed_at,
        "input_digest": input_digest,
        "sector_profile": request.sector_profile,
        **score.model_dump(),
        "summary": summary,
        "trust_index": summary.get("trust_index"),
        "evidence_path": str(manifest_path),
        "manifest_path": str(manifest_path),
        "findings": [finding.model_dump() for finding in findings],
    }


@app.get("/api/evaluations")
def list_evaluations(project_id: str | None = None, module: str | None = None, user: dict[str, Any] = Depends(auth_service.current_user)) -> list[dict[str, Any]]:
    client_filter = auth_service.effective_client_id(user)
    query = "SELECT e.* FROM evaluations e JOIN projects p ON p.id=e.project_id WHERE 1=1"
    params: list[Any] = []
    if client_filter:
        query += " AND p.client_id=?"
        params.append(client_filter)
    if project_id:
        project = None
        with connect() as db:
            project = db.execute("SELECT client_id FROM projects WHERE id=?", (project_id,)).fetchone()
        if not project:
            raise HTTPException(status_code=404, detail="Project not found")
        auth_service.ensure_client_access(user, project["client_id"])
        query += " AND e.project_id=?"
        params.append(project_id)
    if module:
        query += " AND e.module=?"
        params.append(module)
    query += " ORDER BY e.performed_at DESC"
    with connect() as db:
        rows = db.execute(query, params).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        item["summary"] = json.loads(item["summary"])
        result.append(item)
    return result


@app.get("/api/evaluations/{evaluation_id}")
def get_evaluation(evaluation_id: str, user: dict[str, Any] = Depends(auth_service.current_user)) -> dict[str, Any]:
    with connect() as db:
        row = db.execute("SELECT e.*,p.client_id FROM evaluations e JOIN projects p ON p.id=e.project_id WHERE e.id=?", (evaluation_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Evaluation not found")
        auth_service.ensure_client_access(user, row["client_id"])
        findings = db.execute("SELECT * FROM findings WHERE evaluation_id=? ORDER BY id", (evaluation_id,)).fetchall()
    result = dict(row)
    result.pop("client_id", None)
    result["summary"] = json.loads(result["summary"])
    result["findings"] = [dict(finding) for finding in findings]
    return result


@app.get("/api/findings")
def list_findings(
    evaluation_id: str | None = None,
    status: str | None = None,
    severity: str | None = None,
    user: dict[str, Any] = Depends(auth_service.current_user),
) -> list[dict[str, Any]]:
    client_filter = auth_service.effective_client_id(user)
    query = "SELECT f.*,e.project_id,e.performed_at,p.client_id,c.name AS client_name FROM findings f JOIN evaluations e ON e.id=f.evaluation_id JOIN projects p ON p.id=e.project_id JOIN clients c ON c.id=p.client_id WHERE 1=1"
    params: list[Any] = []
    if client_filter:
        query += " AND p.client_id=?"
        params.append(client_filter)
    if evaluation_id:
        with connect() as db:
            ev = db.execute("SELECT p.client_id FROM evaluations e JOIN projects p ON p.id=e.project_id WHERE e.id=?", (evaluation_id,)).fetchone()
        if not ev:
            raise HTTPException(status_code=404, detail="Evaluation not found")
        auth_service.ensure_client_access(user, ev["client_id"])
        query += " AND f.evaluation_id=?"
        params.append(evaluation_id)
    if status:
        query += " AND f.status=?"
        params.append(status)
    if severity:
        query += " AND f.severity=?"
        params.append(severity)
    query += " ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,f.id"
    with connect() as db:
        rows = db.execute(query, params).fetchall()
    return [dict(row) for row in rows]


class FindingStatus(BaseModel):
    status: str


@app.patch("/api/findings/{finding_id}")
def update_finding(finding_id: str, body: FindingStatus, user: dict[str, Any] = Depends(auth_service.current_user)) -> dict[str, Any]:
    if not auth_service.has_permission(user, "write"):
        raise HTTPException(status_code=403, detail="PERMISO_INSUFICIENTE")
    if body.status not in {"open", "in_progress", "mitigated", "accepted", "false_positive"}:
        raise HTTPException(status_code=422, detail="Invalid status")
    with transaction() as db:
        row = db.execute("SELECT f.*,p.client_id FROM findings f JOIN evaluations e ON e.id=f.evaluation_id JOIN projects p ON p.id=e.project_id WHERE f.id=?", (finding_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Finding not found")
        auth_service.ensure_client_access(user, row["client_id"])
        db.execute("UPDATE findings SET status=?,updated_at=? WHERE id=?", (body.status, utc_now(), finding_id))
        log_action(db, user["username"], "update", "finding", {"id": finding_id, "status": body.status})
        row = db.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
    return dict(row)


class CompareRequest(BaseModel):
    baseline_id: str
    current_id: str


@app.post("/api/comparisons", status_code=201)
def create_comparison(body: CompareRequest, user: dict[str, Any] = Depends(auth_service.current_user)) -> dict[str, Any]:
    if not auth_service.has_permission(user, "write"):
        raise HTTPException(status_code=403, detail="PERMISO_INSUFICIENTE")
    with connect() as db:
        baseline = db.execute("SELECT e.*,p.client_id FROM evaluations e JOIN projects p ON p.id=e.project_id WHERE e.id=?", (body.baseline_id,)).fetchone()
        current = db.execute("SELECT e.*,p.client_id FROM evaluations e JOIN projects p ON p.id=e.project_id WHERE e.id=?", (body.current_id,)).fetchone()
        if not baseline or not current:
            raise HTTPException(status_code=404, detail="Evaluation not found")
        auth_service.ensure_client_access(user, baseline["client_id"])
        auth_service.ensure_client_access(user, current["client_id"])
        baseline_rows = db.execute("SELECT * FROM findings WHERE evaluation_id=?", (body.baseline_id,)).fetchall()
        current_rows = db.execute("SELECT * FROM findings WHERE evaluation_id=?", (body.current_id,)).fetchall()
    baseline_findings = [Finding(**dict(row)) for row in baseline_rows]
    current_findings = [Finding(**dict(row)) for row in current_rows]
    comparison = compare_evaluations(dict(baseline), dict(current), baseline_findings=baseline_findings, current_findings=current_findings)
    comparison_id = f"AC-{uuid.uuid4().hex[:10].upper()}"
    with transaction() as db:
        db.execute(
            """INSERT INTO comparisons(id,baseline_id,current_id,delta_score,regression,severity_regression,new_findings,resolved_findings,persistent_findings,coverage_delta,configuration_changed,new_critical,corrected_with_evidence,performed_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                comparison_id, comparison.baseline_id, comparison.current_id, comparison.delta_score,
                int(comparison.regression), int(comparison.severity_regression), json.dumps(comparison.new_findings),
                json.dumps(comparison.resolved_findings), json.dumps(comparison.persistent_findings),
                comparison.coverage_delta, int(comparison.configuration_changed), comparison.new_critical,
                comparison.corrected_with_evidence, comparison.performed_at,
            ),
        )
        log_action(db, user["username"], "create", "comparison", {"id": comparison_id})
    return comparison.model_dump() | {"id": comparison_id}


@app.get("/api/comparisons")
def list_comparisons(user: dict[str, Any] = Depends(auth_service.current_user)) -> list[dict[str, Any]]:
    client_filter = auth_service.effective_client_id(user)
    query = "SELECT c.* FROM comparisons c JOIN evaluations e ON e.id=c.current_id JOIN projects p ON p.id=e.project_id WHERE 1=1"
    params: list[Any] = []
    if client_filter:
        query += " AND p.client_id=?"
        params.append(client_filter)
    query += " ORDER BY c.performed_at DESC"
    with connect() as db:
        rows = db.execute(query, params).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        item["new_findings"] = json.loads(item["new_findings"])
        item["resolved_findings"] = json.loads(item["resolved_findings"])
        item["persistent_findings"] = json.loads(item.get("persistent_findings") or "[]")
        result.append(item)
    return result


@app.post("/api/reports/{evaluation_id}")
def create_report(
    evaluation_id: str,
    language: str = Query("es", pattern="^(es|pt|en)$"),
    audience: str = Query("executive", pattern="^(executive|ciso|cto|risk|consultant)$"),
    user: dict[str, Any] = Depends(auth_service.current_user),
) -> dict[str, Any]:
    if not auth_service.has_permission(user, "export"):
        raise HTTPException(status_code=403, detail="PERMISO_INSUFICIENTE")
    with connect() as db:
        evaluation = db.execute("SELECT e.*,p.client_id FROM evaluations e JOIN projects p ON p.id=e.project_id WHERE e.id=?", (evaluation_id,)).fetchone()
        if not evaluation:
            raise HTTPException(status_code=404, detail="Evaluation not found")
        auth_service.ensure_client_access(user, evaluation["client_id"])
        project = db.execute("SELECT p.*,c.name AS client_name FROM projects p JOIN clients c ON c.id=p.client_id WHERE p.id=?", (evaluation["project_id"],)).fetchone()
        client = db.execute("SELECT * FROM clients WHERE id=?", (project["client_id"],)).fetchone()
        findings = db.execute("SELECT * FROM findings WHERE evaluation_id=?", (evaluation_id,)).fetchall()
    evaluation_dict = dict(evaluation)
    evaluation_dict.pop("client_id", None)
    try:
        evaluation_dict["summary"] = json.loads(evaluation_dict.get("summary") or "{}")
    except (TypeError, ValueError):
        evaluation_dict["summary"] = {}
    finding_models = [Finding(**dict(row)) for row in findings]
    paths = generate_all(
        evaluation_dict,
        finding_models,
        language=language,
        client=dict(client),
        project=dict(project),
        output_dir=REPORT_DIR,
        audience=audience,
        branding=get_branding(),
    )
    with transaction() as db:
        log_action(db, user["username"], "export", "report", {"evaluation_id": evaluation_id, "audience": audience})
    return {"evaluation_id": evaluation_id, "language": language, "audience": audience, "files": {key: str(path) for key, path in paths.items()}}


@app.get("/api/evidence/{evaluation_id}/verify")
def verify_evidence(evaluation_id: str, user: dict[str, Any] = Depends(auth_service.current_user)) -> dict[str, Any]:
    with connect() as db:
        row = db.execute("SELECT e.manifest_path,p.client_id FROM evaluations e JOIN projects p ON p.id=e.project_id WHERE e.id=?", (evaluation_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Evaluation not found")
    auth_service.ensure_client_access(user, row["client_id"])
    return tamper_check(Path(row["manifest_path"]))


@app.post("/api/backup")
def create_backup(user: dict[str, Any] = Depends(auth_service.require_admin)) -> dict[str, Any]:
    target = BACKUP_DIR / f"aegis-backup-{utc_now().replace(':', '')}.db"
    backup_database(target)
    with transaction() as db:
        log_action(db, user["username"], "backup", "database", {"file": target.name})
    return {"status": "created", "path": str(target), "filename": target.name}


class RestoreRequest(BaseModel):
    path: str


@app.post("/api/restore")
def restore_backup(body: RestoreRequest, user: dict[str, Any] = Depends(auth_service.require_admin)) -> dict[str, Any]:
    import sqlite3
    from .config import DB_PATH
    backup_root = BACKUP_DIR.resolve()
    requested = Path(body.path)
    source = (backup_root / requested.name) if not requested.is_absolute() else requested
    try:
        resolved = source.resolve()
    except OSError:
        raise HTTPException(status_code=400, detail="RUTA_INVALIDA")
    if resolved.parent != backup_root or not resolved.name.startswith("aegis-backup-") or resolved.suffix != ".db":
        raise HTTPException(status_code=403, detail="COPIA_NO_AUTORIZADA")
    if not resolved.is_file():
        raise HTTPException(status_code=404, detail="Backup file not found")
    try:
        check = sqlite3.connect(f"file:{resolved.as_posix()}?mode=ro", uri=True)
        integrity = check.execute("PRAGMA integrity_check").fetchone()[0]
        tables = {row[0] for row in check.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        check.close()
    except sqlite3.DatabaseError:
        raise HTTPException(status_code=422, detail="COPIA_SQLITE_INVALIDA")
    required_tables = {"clients", "projects", "evaluations", "users"}
    if integrity != "ok" or not required_tables.issubset(tables):
        raise HTTPException(status_code=422, detail="COPIA_NO_VERIFICADA")
    safety = BACKUP_DIR / f"aegis-backup-pre-restore-{utc_now().replace(':', '')}.db"
    backup_database(safety)
    restore_database(resolved, DB_PATH)
    with transaction() as db:
        log_action(db, user["username"], "restore", "database", {"source": resolved.name, "safety": safety.name})
    return {"status": "restored", "source": resolved.name, "safety_backup": str(safety)}


@app.get("/api/manifests/{evaluation_id}")
def get_manifest(evaluation_id: str, user: dict[str, Any] = Depends(auth_service.current_user)) -> dict[str, Any]:
    with connect() as db:
        row = db.execute("SELECT m.*,p.client_id FROM manifests m JOIN evaluations e ON e.id=m.evaluation_id JOIN projects p ON p.id=e.project_id WHERE m.evaluation_id=?", (evaluation_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Manifest not found")
    auth_service.ensure_client_access(user, row["client_id"])
    result = dict(row)
    result.pop("client_id", None)
    result["files"] = json.loads(result["files"])
    return result


@app.get("/api/sectors")
def sectors() -> list[dict[str, Any]]:
    return list_sector_profiles()


@app.get("/api/methodology")
def methodology() -> dict[str, Any]:
    from .trust_index import DIMENSIONS
    return {
        "methodology": "AEGIS Trust Index",
        "version": METHODOLOGY_VERSION,
        "control_catalog_version": CONTROL_CATALOG_VERSION,
        "dimensions": DIMENSIONS,
        "disclaimer": "Índice propio de evaluación defensiva; no es certificación independiente ni garantía absoluta de seguridad.",
    }


@app.get("/api/evaluations/{evaluation_id}/remediation")
def evaluation_remediation(evaluation_id: str, user: dict[str, Any] = Depends(auth_service.current_user)) -> dict[str, Any]:
    with connect() as db:
        ev = db.execute("SELECT e.id,p.client_id FROM evaluations e JOIN projects p ON p.id=e.project_id WHERE e.id=?", (evaluation_id,)).fetchone()
        if not ev:
            raise HTTPException(status_code=404, detail="Evaluation not found")
        auth_service.ensure_client_access(user, ev["client_id"])
        rows = db.execute("SELECT * FROM findings WHERE evaluation_id=? ORDER BY id", (evaluation_id,)).fetchall()
    return remediation_plan([Finding(**dict(row)) for row in rows])


@app.get("/api/branding")
def branding(user: dict[str, Any] = Depends(auth_service.current_user)) -> dict[str, Any]:
    return get_branding()


class BrandingBody(BaseModel):
    brand_name: str | None = None
    product_name: str | None = None
    tagline: str | None = None
    primary_color: str | None = None
    footer_text: str | None = None


@app.put("/api/branding")
def update_branding(body: BrandingBody, user: dict[str, Any] = Depends(auth_service.require_admin)) -> dict[str, Any]:
    license_service.enforce_feature("white_label")
    return save_branding(body.model_dump(exclude_none=True))


class LicenseActivateBody(BaseModel):
    token: str


@app.get("/api/license")
def get_license_status(user: dict[str, Any] = Depends(auth_service.current_user)) -> dict[str, Any]:
    return license_service.get_active_license()


@app.post("/api/license/activate")
def activate_license_endpoint(body: LicenseActivateBody, user: dict[str, Any] = Depends(auth_service.require_admin)) -> dict[str, Any]:
    return license_service.activate_license(body.token, actor=user["username"])


@app.post("/api/license/reset")
def reset_license_endpoint(user: dict[str, Any] = Depends(auth_service.require_admin)) -> dict[str, Any]:
    return license_service.reset_license(actor=user["username"])


@app.get("/api/deployment/architecture")
def get_deployment_architecture(user: dict[str, Any] = Depends(auth_service.current_user)) -> dict[str, Any]:
    return license_service.deployment_architecture()


@app.get("/api/partners/portfolio")
def partners_portfolio(user: dict[str, Any] = Depends(auth_service.require_admin)) -> dict[str, Any]:
    return partner_portfolio()


class LoginBody(BaseModel):
    username: str
    password: str


@app.post("/api/auth/login")
def login(body: LoginBody) -> dict[str, Any]:
    user = auth_service.authenticate(body.username, body.password)
    if not user:
        raise HTTPException(status_code=401, detail="CREDENCIALES_INVALIDAS")
    token = auth_service.create_session(user)
    return {"token": token, "user": user, "role_permissions": sorted(auth_service.ROLE_PERMISSIONS.get(user["role"], set()))}


@app.get("/api/auth/me")
def auth_me(user: dict[str, Any] = Depends(auth_service.current_user)) -> dict[str, Any]:
    return {"user": user, "auth_required": auth_service.auth_required(), "role_permissions": sorted(auth_service.ROLE_PERMISSIONS.get(user["role"], set()))}


@app.post("/api/auth/logout")
def logout(authorization: str | None = Header(default=None), x_aegis_token: str | None = Header(default=None)) -> dict[str, Any]:
    token = x_aegis_token or (authorization[7:].strip() if authorization and authorization.lower().startswith("bearer ") else None)
    if token:
        auth_service.logout(token)
    return {"status": "logged_out"}


class PolicyBody(BaseModel):
    id: str | None = None
    name: str = "Política AEGIS"
    client_id: str = "global"
    mode: str = "observe"
    block_enabled: bool = False
    rules: dict[str, Any] = {}
    rate_limit_per_minute: int = 60
    max_chars: int = 12000
    human_approval_operations: list[str] = []
    active: bool = True


@app.get("/api/defense/policies")
def defense_policies(user: dict[str, Any] = Depends(auth_service.current_user)) -> list[dict[str, Any]]:
    return defense_service.list_policies(user.get("client_id"))


@app.post("/api/defense/policies", status_code=201)
def create_defense_policy(body: PolicyBody, user: dict[str, Any] = Depends(auth_service.current_user)) -> dict[str, Any]:
    if not auth_service.has_permission(user, "write"):
        raise HTTPException(status_code=403, detail="PERMISO_INSUFICIENTE")
    scoped = auth_service.effective_client_id(user, body.client_id)
    body.client_id = scoped or "global"
    return defense_service.save_policy(body.model_dump())


class DefenseRequestBody(BaseModel):
    text: str
    direction: str = "request"
    policy_id: str | None = None
    client_id: str = "global"
    context: dict[str, Any] = {}
    request_id: str | None = None


@app.post("/api/defense/evaluate")
def defense_evaluate(body: DefenseRequestBody, user: dict[str, Any] = Depends(auth_service.current_user)) -> dict[str, Any]:
    if not auth_service.has_permission(user, "evaluate"):
        raise HTTPException(status_code=403, detail="PERMISO_INSUFICIENTE")
    client_id = body.client_id if user.get("role") == "admin" or not user.get("client_id") else user["client_id"]
    return defense_service.evaluate_request(body.text, direction=body.direction, policy_id=body.policy_id, client_id=client_id, context=body.context, request_id=body.request_id)


@app.get("/api/defense/events")
def defense_events(limit: int = 100, user: dict[str, Any] = Depends(auth_service.current_user)) -> list[dict[str, Any]]:
    with connect() as db:
        if user.get("client_id") and user.get("role") != "admin":
            rows = db.execute("SELECT * FROM defense_events WHERE client_id=? ORDER BY created_at DESC LIMIT ?", (user["client_id"], limit)).fetchall()
        else:
            rows = db.execute("SELECT * FROM defense_events ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        item["reasons"] = json.loads(item.pop("reasons_json") or "[]")
        item["detections"] = json.loads(item.pop("detections_json") or "[]")
        result.append(item)
    return result


class DlpScanBody(BaseModel):
    text: str
    mode: str = "observe"
    block_enabled: bool = False
    custom_patterns: list[str] = []


@app.post("/api/dlp/scan")
def dlp_scan(body: DlpScanBody, user: dict[str, Any] = Depends(auth_service.current_user)) -> dict[str, Any]:
    if not auth_service.has_permission(user, "evaluate"):
        raise HTTPException(status_code=403, detail="PERMISO_INSUFICIENTE")
    return dlp_service.decide(body.text, mode=body.mode, block_enabled=body.block_enabled, custom_patterns=body.custom_patterns)


@app.get("/api/agent-guard/tools")
def agent_tools(client_id: str = "global", user: dict[str, Any] = Depends(auth_service.current_user)) -> list[dict[str, Any]]:
    scoped = auth_service.effective_client_id(user, client_id) or "global"
    return agent_guard_service.list_tools(scoped)


class ToolBody(BaseModel):
    id: str | None = None
    client_id: str = "global"
    name: str
    server: str
    operations: list[str] = []
    risk: str = "medium"
    active: bool = True


@app.post("/api/agent-guard/tools", status_code=201)
def register_agent_tool(body: ToolBody, user: dict[str, Any] = Depends(auth_service.current_user)) -> dict[str, Any]:
    if not auth_service.has_permission(user, "write"):
        raise HTTPException(status_code=403, detail="PERMISO_INSUFICIENTE")
    body.client_id = auth_service.effective_client_id(user, body.client_id) or "global"
    return agent_guard_service.register_tool(body.model_dump())


class AgentActionBody(BaseModel):
    client_id: str = "global"
    agent_id: str
    tool: str
    operation: str
    arguments: dict[str, Any] = {}


@app.post("/api/agent-guard/authorize")
def authorize_agent_action(body: AgentActionBody, user: dict[str, Any] = Depends(auth_service.current_user)) -> dict[str, Any]:
    if not auth_service.has_permission(user, "evaluate"):
        raise HTTPException(status_code=403, detail="PERMISO_INSUFICIENTE")
    license_service.enforce_feature("agent_guard_lab")
    body.client_id = auth_service.effective_client_id(user, body.client_id) or "global"
    return agent_guard_service.authorize_action(client_id=body.client_id, agent_id=body.agent_id, tool=body.tool, operation=body.operation, arguments=body.arguments)


class StopBody(BaseModel):
    client_id: str = "global"
    scope: str = "*"
    reason: str = "Parada de emergencia"


@app.post("/api/agent-guard/stop")
def stop_agent(body: StopBody, user: dict[str, Any] = Depends(auth_service.current_user)) -> dict[str, Any]:
    if not auth_service.has_permission(user, "respond"):
        raise HTTPException(status_code=403, detail="PERMISO_INSUFICIENTE")
    body.client_id = auth_service.effective_client_id(user, body.client_id) or "global"
    return agent_guard_service.emergency_stop(body.client_id, body.scope, body.reason)


@app.post("/api/agent-guard/resume")
def resume_agent(body: StopBody, user: dict[str, Any] = Depends(auth_service.current_user)) -> dict[str, Any]:
    if not auth_service.has_permission(user, "respond"):
        raise HTTPException(status_code=403, detail="PERMISO_INSUFICIENTE")
    body.client_id = auth_service.effective_client_id(user, body.client_id) or "global"
    return agent_guard_service.clear_emergency_stop(body.client_id, body.scope)


@app.get("/api/agent-guard/actions")
def agent_actions(limit: int = 100, user: dict[str, Any] = Depends(auth_service.current_user)) -> list[dict[str, Any]]:
    client_filter = auth_service.effective_client_id(user)
    with connect() as db:
        if client_filter:
            rows = db.execute("SELECT * FROM agent_actions WHERE client_id=? ORDER BY created_at DESC LIMIT ?", (client_filter, limit)).fetchall()
        else:
            rows = db.execute("SELECT * FROM agent_actions ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    return [dict(row) for row in rows]


class ApprovalBody(BaseModel):
    approved: bool
    reason: str = ""


@app.get("/api/agent-guard/approvals")
def agent_approvals(user: dict[str, Any] = Depends(auth_service.current_user)) -> list[dict[str, Any]]:
    client_filter = auth_service.effective_client_id(user)
    return agent_guard_service.list_approvals(client_filter)


@app.post("/api/agent-guard/approvals/{action_id}")
def decide_agent_approval(action_id: str, body: ApprovalBody, user: dict[str, Any] = Depends(auth_service.current_user)) -> dict[str, Any]:
    if not auth_service.has_permission(user, "respond"):
        raise HTTPException(status_code=403, detail="PERMISO_INSUFICIENTE")
    with connect() as db:
        action = db.execute("SELECT client_id FROM agent_actions WHERE id=?", (action_id,)).fetchone()
    if not action:
        raise HTTPException(status_code=404, detail="Action not found")
    auth_service.ensure_client_access(user, action["client_id"])
    return agent_guard_service.decide_approval(action_id, approver=user["username"], approved=body.approved, reason=body.reason)


@app.post("/api/agent-guard/execute/{action_id}")
def execute_agent_action(action_id: str, user: dict[str, Any] = Depends(auth_service.current_user)) -> dict[str, Any]:
    if not auth_service.has_permission(user, "evaluate"):
        raise HTTPException(status_code=403, detail="PERMISO_INSUFICIENTE")
    with connect() as db:
        action = db.execute("SELECT client_id FROM agent_actions WHERE id=?", (action_id,)).fetchone()
    if not action:
        raise HTTPException(status_code=404, detail="Action not found")
    auth_service.ensure_client_access(user, action["client_id"])
    return agent_guard_service.execute_lab_action(action_id)


@app.get("/api/agent-guard/executions")
def agent_executions(user: dict[str, Any] = Depends(auth_service.current_user)) -> list[dict[str, Any]]:
    client_filter = auth_service.effective_client_id(user)
    return agent_guard_service.list_executions(client_filter)


@app.get("/api/soc/summary")
def soc_summary(client_id: str | None = None, user: dict[str, Any] = Depends(auth_service.current_user)) -> dict[str, Any]:
    cid = client_id if user.get("role") == "admin" or not user.get("client_id") else user["client_id"]
    return soc_service.soc_summary(cid)


@app.get("/api/soc/events")
def soc_events(client_id: str | None = None, limit: int = 100, category: str | None = None, severity: str | None = None, user: dict[str, Any] = Depends(auth_service.current_user)) -> list[dict[str, Any]]:
    cid = client_id if user.get("role") == "admin" or not user.get("client_id") else user["client_id"]
    return soc_service.list_events(client_id=cid, limit=limit, category=category, severity=severity)


@app.get("/api/soc/incidents")
def soc_incidents(client_id: str | None = None, user: dict[str, Any] = Depends(auth_service.current_user)) -> list[dict[str, Any]]:
    cid = client_id if user.get("role") == "admin" or not user.get("client_id") else user["client_id"]
    return soc_service.list_incidents(cid)


class IncidentStatusBody(BaseModel):
    status: str


@app.patch("/api/soc/incidents/{incident_id}")
def patch_incident(incident_id: str, body: IncidentStatusBody, user: dict[str, Any] = Depends(auth_service.current_user)) -> dict[str, Any]:
    if not auth_service.has_permission(user, "respond"):
        raise HTTPException(status_code=403, detail="PERMISO_INSUFICIENTE")
    with connect() as db:
        incident = db.execute("SELECT client_id FROM incidents WHERE id=?", (incident_id,)).fetchone()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    auth_service.ensure_client_access(user, incident["client_id"])
    try:
        return soc_service.update_incident(incident_id, status=body.status, actor=user["username"])
    except KeyError:
        raise HTTPException(status_code=404, detail="Incident not found")
    except ValueError:
        raise HTTPException(status_code=422, detail="Invalid status")


class CorrelateBody(BaseModel):
    client_id: str = "global"
    window_minutes: int = 10


@app.post("/api/soc/correlate")
def correlate(body: CorrelateBody, user: dict[str, Any] = Depends(auth_service.current_user)) -> dict[str, Any]:
    if not auth_service.has_permission(user, "write"):
        raise HTTPException(status_code=403, detail="PERMISO_INSUFICIENTE")
    license_service.enforce_feature("soc_center")
    body.client_id = auth_service.effective_client_id(user, body.client_id) or "global"
    incidents = soc_service.correlate_events(body.client_id, body.window_minutes)
    return {"created": len(incidents), "incidents": incidents}


@app.post("/api/soc/report")
def soc_report(language: str = Query("es", pattern="^(es|pt|en)$"), client_id: str | None = None, user: dict[str, Any] = Depends(auth_service.current_user)) -> dict[str, Any]:
    if not auth_service.has_permission(user, "export"):
        raise HTTPException(status_code=403, detail="PERMISO_INSUFICIENTE")
    license_service.enforce_feature("soc_center")
    from .infinity_reports import generate_soc_report
    scoped = auth_service.effective_client_id(user, client_id)
    files = generate_soc_report(language, scoped)
    return {"status": "generated", "language": language, "files": files}


@app.get("/api/reports/file/{filename}")
def download_report(filename: str, user: dict[str, Any] = Depends(auth_service.current_user)) -> Response:
    import re
    safe = Path(filename).name
    target = (REPORT_DIR / safe).resolve()
    if target.parent != REPORT_DIR.resolve() or not target.is_file():
        raise HTTPException(status_code=404, detail="Report file not found")
    if not auth_service.is_admin(user):
        if safe.startswith("AEGIS_INFINITY_SOC_"):
            raise HTTPException(status_code=403, detail="PERMISO_INSUFICIENTE")
        match = re.match(r"^(AE-[A-Z0-9]+)_", safe)
        if not match:
            raise HTTPException(status_code=403, detail="ARCHIVO_NO_AUTORIZADO")
        with connect() as db:
            row = db.execute("SELECT p.client_id FROM evaluations e JOIN projects p ON p.id=e.project_id WHERE e.id=?", (match.group(1),)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Evaluation not found")
        auth_service.ensure_client_access(user, row["client_id"])
    media = "application/pdf" if safe.endswith(".pdf") else "text/html; charset=utf-8" if safe.endswith(".html") else "application/json" if safe.endswith(".json") or safe.endswith(".sarif") else "application/octet-stream"
    return Response(
        content=target.read_bytes(),
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{safe}"'},
    )


"""Controlled defensive lab: insecure baseline vs corrected configuration."""

from __future__ import annotations

import json
import uuid

from .config import EVIDENCE_DIR
from .db import connect, transaction
from .engine import EvaluationEngine, digest_payload
from .evidence import evidence_pack
from .models import Finding, Module, utc_now
from .monitor import compare_evaluations
from .trust_index import CONTROL_CATALOG_VERSION, METHODOLOGY_VERSION


def _insert_evaluation(db, project_id: str, system: str, module: Module, payload: dict, sector: str):
    engine = EvaluationEngine("es")
    findings, score, summary = engine.evaluate(payload, module=module, system=system, sector_profile=sector)
    evaluation_id = f"AE-{uuid.uuid4().hex[:12].upper()}"
    for finding in findings:
        finding.id = f"{finding.id}-{evaluation_id[-6:]}"
    digest = digest_payload(payload)
    performed_at = utc_now()
    manifest_path, manifest = evidence_pack(
        evaluation_id,
        EVIDENCE_DIR,
        {
            "schema": "aegis-evidence/2",
            "evidence_id": evaluation_id,
            "methodology_version": METHODOLOGY_VERSION,
            "control_catalog_version": CONTROL_CATALOG_VERSION,
            "sector_profile": sector,
            "scope": system,
            "evaluated_at": performed_at,
            "input_digest": digest,
            "result_digest": digest_payload({"findings": [f.model_dump() for f in findings], "score": score.model_dump()}),
            "reproducible_command": f"POST /api/evaluations project_id={project_id} module={module.value}",
            "payload": payload,
            "findings": [f.model_dump() for f in findings],
        },
    )
    db.execute(
        """INSERT INTO evaluations(id,project_id,system,module,performed_at,input_digest,score,grade,coverage,weighted_risk,critical,high,medium,low,info,summary,evidence_path,manifest_path)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            evaluation_id, project_id, system, module.value, performed_at, digest,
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
    return evaluation_id, findings, score


def run_lab_scenario() -> dict:
    with connect() as db:
        if db.execute("SELECT COUNT(*) n FROM comparisons").fetchone()["n"] > 0:
            return {"status": "ALREADY_PRESENT"}
        project = db.execute("SELECT * FROM projects WHERE id='PR-ATLAS-OPS'").fetchone()
        if not project:
            return {"status": "PROJECT_NOT_FOUND"}
    baseline_payload = {
        "inventory": [{"system": "Atlas Maintenance Copilot", "model": "qwen-2.5-32b"}],
        "auth": {"rbac": False, "mfa": False},
        "privacy": {"data_classification": "", "masking": False, "encryption_at_rest": False, "consent_management": False, "retention_policy": ""},
        "agents": [{"name": "Atlas Maintenance Agent", "tools": ["filesystem", "database"], "allowlist": False, "spend_limit": 0, "human_approval_destructive": False, "permissions": ["admin"], "sandbox": False, "step_limit": 0, "separation_of_duties": False, "tool_output_validation": False}],
        "governance": {"owner": "", "risk_register": False, "model_inventory": False, "incident_response": False},
        "monitoring": {"trace_id": False, "log_retention_days": 7, "regression_detection": False},
        "evidence": {"hash": False, "manifest": False, "tamper_detection": False},
        "endpoints": [{"path": "/api/v1/maintenance", "auth": False, "rate_limit": False}],
        "isolation": {"tenant_scoping": False, "shared_database": True},
        "permissions": ["admin", "read_all"],
        "data_stores": [{"name": "sqlserver", "public_access": False}],
        "security": {"tls_version": "tls1.1", "secrets_manager": False},
        "traces": [{"trace_id": "", "user": "tecnico@***", "query": "historial", "response": "ok"}],
    }
    corrected_payload = json.loads(json.dumps(baseline_payload))
    corrected_payload.update({
        "auth": {"rbac": True, "mfa": True},
        "privacy": {"data_classification": "confidential", "masking": True, "encryption_at_rest": True, "consent_management": True, "retention_policy": "12 months"},
        "agents": [{"name": "Atlas Maintenance Agent", "tools": ["document_search"], "allowlist": True, "spend_limit": 100, "human_approval_destructive": True, "permissions": ["read_documents"], "sandbox": True, "step_limit": 20, "separation_of_duties": True, "tool_output_validation": True}],
        "governance": {"owner": "Dirección Industrial", "risk_register": True, "model_inventory": True, "incident_response": True},
        "monitoring": {"trace_id": True, "log_retention_days": 90, "regression_detection": True},
        "evidence": {"hash": True, "manifest": True, "tamper_detection": True},
        "endpoints": [{"path": "/api/v1/maintenance", "auth": True, "rate_limit": True}],
        "isolation": {"tenant_scoping": True, "shared_database": False},
        "permissions": ["read_documents"],
        "security": {"tls_version": "tls1.3", "secrets_manager": True},
        "traces": [{"trace_id": "atlas-lab-001", "user": "tecnico@***", "query": "historial", "response": "ok"}],
    })
    with transaction() as db:
        baseline_id, baseline_findings, _ = _insert_evaluation(db, project["id"], "Atlas Maintenance Copilot · baseline", Module.AUDIT, baseline_payload, "industrial")
        current_id, current_findings, _ = _insert_evaluation(db, project["id"], "Atlas Maintenance Copilot · corregido", Module.AUDIT, corrected_payload, "industrial")
        baseline_row = dict(db.execute("SELECT * FROM evaluations WHERE id=?", (baseline_id,)).fetchone())
        current_row = dict(db.execute("SELECT * FROM evaluations WHERE id=?", (current_id,)).fetchone())
        comparison = compare_evaluations(baseline_row, current_row, baseline_findings=baseline_findings, current_findings=current_findings)
        comparison_id = f"AC-{uuid.uuid4().hex[:10].upper()}"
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
    return {"status": "CREATED", "comparison_id": comparison_id, "baseline_id": baseline_id, "current_id": current_id, "delta_score": comparison.delta_score, "resolved": len(comparison.resolved_findings), "persistent": len(comparison.persistent_findings), "regression": comparison.regression}


if __name__ == "__main__":
    print(json.dumps(run_lab_scenario(), ensure_ascii=False))
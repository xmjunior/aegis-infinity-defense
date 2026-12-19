from __future__ import annotations

import json
import uuid

from fastapi.testclient import TestClient

from app.engine import EvaluationEngine
from app.main import app
from app.models import Module, Severity
from app.remediation import remediation_plan
from app.trust_index import METHODOLOGY_VERSION, compute_trust_index

client = TestClient(app)


def payload():
    return {
        "inventory": [{"system": "Titanium", "model": "local"}],
        "auth": {"rbac": True},
        "privacy": {"data_classification": "internal", "masking": True, "encryption_at_rest": True, "consent_management": True, "retention_policy": "12 months"},
        "agents": [{"name": "Agent", "tools": ["search"], "allowlist": True, "spend_limit": 10, "human_approval_destructive": True, "permissions": ["read"], "sandbox": True, "step_limit": 20, "separation_of_duties": True, "tool_output_validation": True}],
        "governance": {"owner": "Owner", "risk_register": True, "model_inventory": True, "incident_response": True},
        "monitoring": {"trace_id": True, "log_retention_days": 90, "regression_detection": True},
        "evidence": {"hash": True, "manifest": True, "tamper_detection": True},
        "endpoints": [{"path": "/api", "auth": True, "rate_limit": True}],
        "isolation": {"tenant_scoping": True, "shared_database": False},
        "permissions": ["read"],
        "data_stores": [],
        "security": {"tls_version": "tls1.3", "secrets_manager": True},
        "traces": [{"trace_id": "t1"}],
    }


def titles(p, module=Module.AUDIT, sector="generic"):
    findings, _, _ = EvaluationEngine().evaluate(p, module=module, system="Titanium", sector_profile=sector)
    return [f.title for f in findings]


def test_llm_untrusted_instruction_rule():
    p = payload(); p["llm"] = {"untrusted_instruction_handling": False}
    assert any("instrucciones no confiables" in x for x in titles(p))


def test_llm_output_validation_rule():
    p = payload(); p["llm"] = {"output_validation": False}
    assert any("Validación de salidas" in x for x in titles(p))


def test_rag_document_acl_critical():
    p = payload(); p["rag"] = {"document_acl": False}
    findings, _, _ = EvaluationEngine().evaluate(p, module=Module.PRIVACY, system="RAG")
    assert any(f.severity == Severity.CRITICAL and "RAG" in f.title for f in findings)


def test_rag_embedding_pii_critical():
    p = payload(); p["rag"] = {"embedding_pii": True}
    findings, _, _ = EvaluationEngine().evaluate(p, module=Module.PRIVACY, system="RAG")
    assert any(f.severity == Severity.CRITICAL for f in findings)


def test_mcp_allowlist_rule():
    p = payload(); p["mcp"] = {"server_allowlist": False}
    findings, _, _ = EvaluationEngine().evaluate(p, module=Module.AGENT_GUARD, system="MCP")
    assert any("Servidores MCP" in f.title for f in findings)


def test_mcp_auth_rule():
    p = payload(); p["mcp"] = {"server_auth": False}
    assert any("Autenticación de servidor MCP" in x for x in titles(p, Module.AUDIT))


def test_human_oversight_disabled_critical():
    p = payload(); p["human_oversight"] = {"enabled": False}
    findings, _, _ = EvaluationEngine().evaluate(p, module=Module.GOVERNANCE, system="Oversight")
    assert any(f.severity == Severity.CRITICAL for f in findings)


def test_traceability_decision_log_rule():
    p = payload(); p["traceability"] = {"decision_log": False}
    assert any("Registro de decisiones" in x for x in titles(p, Module.MONITOR))


def test_vendor_security_review_rule():
    p = payload(); p["vendors"] = [{"name": "Proveedor", "security_review": False}]
    assert any("Proveedor sin revisión" in x for x in titles(p, Module.GOVERNANCE))


def test_dependency_pinning_rule():
    p = payload(); p["dependencies"] = [{"name": "lib", "pinned": False}]
    assert any("Dependencia sin versión" in x for x in titles(p, Module.GOVERNANCE))


def test_resilience_backup_tested_rule():
    p = payload(); p["resilience"] = {"backup_tested": False}
    assert any("Copias de seguridad no probadas" in x for x in titles(p, Module.MONITOR))


def test_agent_sandbox_rule():
    p = payload(); p["agents"][0]["sandbox"] = False
    assert any("Agente sin sandbox" in x for x in titles(p, Module.AGENT_GUARD))


def test_agent_step_limit_rule():
    p = payload(); p["agents"][0]["step_limit"] = 0
    assert any("sin límite de pasos" in x for x in titles(p, Module.AGENT_GUARD))


def test_sector_banking_adds_controls():
    p = payload()
    result = titles(p, Module.GOVERNANCE, sector="banking_fintech")
    assert any("banca" in x.lower() or "modelo" in x.lower() or "residencia" in x.lower() for x in result)


def test_sector_industrial_adds_controls():
    p = payload()
    result = titles(p, Module.AGENT_GUARD, sector="industrial")
    assert any("industrial" in x.lower() or "OT" in x for x in result)


def test_trust_index_version_and_dimensions():
    findings, score, summary = EvaluationEngine().evaluate(payload(), module=Module.AUDIT, system="Trust")
    trust = summary["trust_index"]
    assert trust["version"] == METHODOLOGY_VERSION
    assert len(trust["dimensions"]) == 8


def test_trust_index_critical_cap():
    p = payload(); p["privacy"]["masking"] = False
    findings, score, summary = EvaluationEngine().evaluate(p, module=Module.PRIVACY, system="Critical")
    assert summary["trust_index"]["index"] <= 59


def test_not_evaluated_controls_listed():
    p = payload(); p["agents"] = []
    _, _, summary = EvaluationEngine().evaluate(p, module=Module.AGENT_GUARD, system="NotEval")
    assert summary["not_evaluated_controls"]


def test_remediation_plan_has_required_fields():
    p = payload(); p["auth"]["rbac"] = False
    findings, _, _ = EvaluationEngine().evaluate(p, module=Module.AUDIT, system="Plan")
    plan = remediation_plan(findings)
    item = plan["items"][0]
    for field in ("technical_explanation", "business_impact", "evidence", "priority", "recommendation", "owner_suggestion", "effort_estimate", "acceptance_criteria", "revalidation_procedure"):
        assert item[field]


def test_sectors_endpoint():
    response = client.get("/api/sectors")
    assert response.status_code == 200
    assert len(response.json()) >= 6


def test_methodology_endpoint():
    response = client.get("/api/methodology")
    assert response.status_code == 200
    assert response.json()["version"] == METHODOLOGY_VERSION


def test_branding_roundtrip():
    response = client.put("/api/branding", json={"brand_name": "Partner Demo", "primary_color": "#112233"})
    assert response.status_code == 200
    assert response.json()["brand_name"] == "Partner Demo"
    assert client.get("/api/branding").json()["primary_color"] == "#112233"


def test_partner_portfolio():
    response = client.get("/api/partners/portfolio")
    assert response.status_code == 200
    assert "portfolio" in response.json()


def test_remediation_endpoint():
    clients = client.get("/api/clients").json()
    projects = client.get("/api/projects").json()
    response = client.post("/api/evaluations", json={
        "project_id": projects[0]["id"], "system": "Titanium", "module": "audit", "payload": {**payload(), "auth": {"rbac": False}}, "language": "es", "sector_profile": "banking_fintech"
    })
    assert response.status_code == 201
    evaluation = response.json()
    plan = client.get(f"/api/evaluations/{evaluation['id']}/remediation")
    assert plan.status_code == 200
    assert plan.json()["total"] >= 1


def test_evidence_contains_methodology_version():
    projects = client.get("/api/projects").json()
    response = client.post("/api/evaluations", json={
        "project_id": projects[0]["id"], "system": "Titanium", "module": "evidence", "payload": payload(), "language": "es"
    })
    assert response.status_code == 201
    evidence = json.loads(open(response.json()["manifest_path"].replace("-manifest.json", "-evidence.json"), encoding="utf-8").read())
    assert evidence["methodology_version"] == METHODOLOGY_VERSION
    assert evidence["control_catalog_version"]


def test_dashboard_risk_matrix_has_finding_ids():
    data = client.get("/api/dashboard").json()
    assert isinstance(data["risk_matrix"], dict)
    for value in data["risk_matrix"].values():
        assert "finding_ids" in value
        assert value["count"] == len(value["finding_ids"])

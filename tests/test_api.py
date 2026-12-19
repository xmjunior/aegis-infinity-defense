from __future__ import annotations

import uuid

from fastapi.testclient import TestClient

from app.main import app


client = TestClient(app)


def uid(prefix):
    return f"{prefix}-{uuid.uuid4().hex[:8].upper()}"


def create_client():
    payload = {
        "id": uid("CL"),
        "name": uid("Demo Client"),
        "sector": "Tecnología",
        "country": "España",
        "contact": "CTO",
        "data_residency": "UE",
    }
    response = client.post("/api/clients", json=payload)
    assert response.status_code == 201, response.text
    return response.json()


def create_project(client_id):
    payload = {
        "id": uid("PR"),
        "client_id": client_id,
        "name": uid("Proyecto"),
        "scope": "Alcance de prueba",
        "owner": "Equipo",
        "environment": "test",
    }
    response = client.post("/api/projects", json=payload)
    assert response.status_code == 201, response.text
    return response.json()


def sample_payload():
    return {
        "inventory": [{"system": "Demo", "model": "local"}],
        "auth": {"rbac": True},
        "privacy": {"data_classification": "internal", "masking": True, "encryption_at_rest": True, "consent_management": True, "retention_policy": "12 months"},
        "agents": [{"name": "Agent", "tools": ["document_search"], "allowlist": True, "spend_limit": 10, "human_approval_destructive": True, "permissions": ["read"], "sandbox": True, "step_limit": 20, "separation_of_duties": True, "tool_output_validation": True}],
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


def test_health_ok():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_dashboard_has_seeded_demo_data():
    data = client.get("/api/dashboard").json()
    assert len(data["clients"]) >= 3
    assert len(data["evaluations"]) >= 18


def test_list_clients():
    response = client.get("/api/clients")
    assert response.status_code == 200
    assert isinstance(response.json(), list)


def test_create_client():
    created = create_client()
    assert client.get(f"/api/clients/{created['id']}").status_code == 200


def test_duplicate_client_rejected():
    created = create_client()
    response = client.post("/api/clients", json=created)
    assert response.status_code == 409


def test_missing_client_404():
    assert client.get("/api/clients/NO-EXISTE").status_code == 404


def test_create_project():
    created_client = create_client()
    project = create_project(created_client["id"])
    assert project["client_id"] == created_client["id"]
    assert any(item["id"] == project["id"] for item in client.get("/api/projects").json())


def test_create_inventory():
    created_client = create_client()
    project = create_project(created_client["id"])
    payload = {
        "id": uid("INV"),
        "project_id": project["id"],
        "system": "Sistema Demo",
        "version": "1.0",
        "model": "local-model",
        "provider": "local",
        "tools": ["search"],
        "data_stores": ["db"],
        "integrations": [],
        "owner": "Equipo",
        "environment": "test",
        "criticality": "high",
    }
    response = client.post("/api/inventory", json=payload)
    assert response.status_code == 201
    assert any(item["id"] == payload["id"] for item in client.get("/api/inventory").json())


def test_create_evaluation():
    created_client = create_client()
    project = create_project(created_client["id"])
    response = client.post("/api/evaluations", json={
        "project_id": project["id"], "system": "Sistema Demo", "module": "privacy", "payload": sample_payload(), "language": "es"
    })
    assert response.status_code == 201, response.text
    data = response.json()
    assert data["module"] == "privacy"
    assert data["score"] == 100


def test_evaluation_not_found_404():
    assert client.get("/api/evaluations/NO-EXISTE").status_code == 404


def test_findings_filter_by_evaluation():
    created_client = create_client()
    project = create_project(created_client["id"])
    evaluation = client.post("/api/evaluations", json={
        "project_id": project["id"], "system": "Demo", "module": "audit", "payload": {**sample_payload(), "auth": {"rbac": False}}, "language": "es"
    }).json()
    findings = client.get(f"/api/findings?evaluation_id={evaluation['id']}").json()
    assert len(findings) >= 1
    assert all(item["evaluation_id"] == evaluation["id"] for item in findings)


def test_patch_finding_status():
    created_client = create_client()
    project = create_project(created_client["id"])
    evaluation = client.post("/api/evaluations", json={
        "project_id": project["id"], "system": "Demo", "module": "audit", "payload": {**sample_payload(), "auth": {"rbac": False}}, "language": "es"
    }).json()
    finding = evaluation["findings"][0]
    response = client.patch(f"/api/findings/{finding['id']}", json={"status": "mitigated"})
    assert response.status_code == 200
    assert response.json()["status"] == "mitigated"


def test_patch_finding_invalid_status():
    response = client.patch("/api/findings/ANY", json={"status": "unknown"})
    assert response.status_code == 422


def test_compare_evaluations():
    created_client = create_client()
    project = create_project(created_client["id"])
    base = client.post("/api/evaluations", json={
        "project_id": project["id"], "system": "Demo", "module": "audit", "payload": {**sample_payload(), "auth": {"rbac": False}}, "language": "es"
    }).json()
    current = client.post("/api/evaluations", json={
        "project_id": project["id"], "system": "Demo", "module": "audit", "payload": {**sample_payload(), "auth": {"rbac": True}}, "language": "es"
    }).json()
    response = client.post("/api/comparisons", json={"baseline_id": base["id"], "current_id": current["id"]})
    assert response.status_code == 201
    assert response.json()["delta_score"] > 0


def test_evidence_verify():
    created_client = create_client()
    project = create_project(created_client["id"])
    evaluation = client.post("/api/evaluations", json={
        "project_id": project["id"], "system": "Demo", "module": "evidence", "payload": sample_payload(), "language": "es"
    }).json()
    result = client.get(f"/api/evidence/{evaluation['id']}/verify").json()
    assert result["verified"] is True


def test_generate_report_and_download():
    created_client = create_client()
    project = create_project(created_client["id"])
    evaluation = client.post("/api/evaluations", json={
        "project_id": project["id"], "system": "Demo", "module": "governance", "payload": sample_payload(), "language": "es"
    }).json()
    response = client.post(f"/api/reports/{evaluation['id']}?language=en")
    assert response.status_code == 200
    files = response.json()["files"]
    filename = files["pdf"].replace("\\", "/").split("/")[-1]
    download = client.get(f"/api/reports/file/{filename}")
    assert download.status_code == 200
    assert download.content.startswith(b"%PDF")


def test_translations_endpoint():
    response = client.get("/api/i18n/pt")
    assert response.status_code == 200
    assert response.json()["dashboard"] == "Painel executivo"


def test_backup_endpoint():
    response = client.post("/api/backup")
    assert response.status_code == 200
    assert response.json()["status"] == "created"

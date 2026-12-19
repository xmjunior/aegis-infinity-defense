from __future__ import annotations

import copy

from app.engine import EvaluationEngine, digest_payload
from app.models import Confidence, Module, Severity


def secure_payload():
    return {
        "inventory": [{"system": "A", "model": "M"}],
        "auth": {"rbac": True, "mfa": True},
        "privacy": {
            "data_classification": "confidential",
            "masking": True,
            "encryption_at_rest": True,
            "consent_management": True,
            "retention_policy": "12 months",
        },
        "agents": [{
            "name": "Agent",
            "tools": ["document_search"],
            "allowlist": True,
            "spend_limit": 100,
            "human_approval_destructive": True,
            "permissions": ["read_documents"],
            "sandbox": True,
            "step_limit": 20,
            "separation_of_duties": True,
            "tool_output_validation": True,
        }],
        "governance": {"owner": "Owner", "risk_register": True, "model_inventory": True, "incident_response": True},
        "monitoring": {"trace_id": True, "log_retention_days": 90, "regression_detection": True},
        "evidence": {"hash": True, "manifest": True, "tamper_detection": True},
        "endpoints": [{"path": "/api", "auth": True, "rate_limit": True}],
        "isolation": {"tenant_scoping": True, "shared_database": False},
        "permissions": ["read_documents"],
        "data_stores": [{"name": "db", "public_access": False}],
        "security": {"tls_version": "tls1.3", "secrets_manager": True},
        "traces": [{"trace_id": "t1", "request": "ok", "response": "ok"}],
    }


def rule_titles(payload, module):
    findings, _, _ = EvaluationEngine().evaluate(payload, module=module, system="Test")
    return [finding.title for finding in findings]


def test_secure_payload_has_no_critical_or_high_findings():
    findings, score, _ = EvaluationEngine().evaluate(secure_payload(), module=Module.AUDIT, system="Secure")
    assert not [f for f in findings if f.severity in (Severity.CRITICAL, Severity.HIGH)]
    assert score.grade == "A"


def test_digest_is_deterministic():
    payload = secure_payload()
    assert digest_payload(payload) == digest_payload(copy.deepcopy(payload))


def test_digest_changes_with_payload():
    payload = secure_payload()
    assert digest_payload(payload) != digest_payload({**payload, "extra": 1})


def test_audit_detects_unauthenticated_endpoint():
    payload = secure_payload()
    payload["endpoints"] = [{"path": "/api", "auth": False, "rate_limit": True}]
    assert "Endpoints sin autenticación obligatoria" in rule_titles(payload, Module.AUDIT)


def test_audit_detects_missing_rate_limit():
    payload = secure_payload()
    payload["endpoints"] = [{"path": "/api", "auth": True, "rate_limit": False}]
    assert "Endpoints sin límite de consumo" in rule_titles(payload, Module.AUDIT)


def test_audit_detects_missing_rbac():
    payload = secure_payload()
    payload["auth"]["rbac"] = False
    assert "Autorización granular no confirmada" in rule_titles(payload, Module.AUDIT)


def test_audit_detects_old_tls():
    payload = secure_payload()
    payload["security"]["tls_version"] = "tls1.1"
    assert "Transporte no protegido o versión TLS obsoleta" in rule_titles(payload, Module.AUDIT)


def test_audit_detects_missing_secrets_manager():
    payload = secure_payload()
    payload["security"]["secrets_manager"] = False
    assert "Secretos sin gestor centralizado" in rule_titles(payload, Module.AUDIT)


def test_privacy_detects_missing_classification():
    payload = secure_payload()
    payload["privacy"]["data_classification"] = ""
    assert "Clasificación de datos no definida" in rule_titles(payload, Module.PRIVACY)


def test_privacy_detects_masking_disabled():
    payload = secure_payload()
    payload["privacy"]["masking"] = False
    assert "Datos sensibles sin enmascarar en trazas" in rule_titles(payload, Module.PRIVACY)


def test_privacy_detects_encryption_disabled():
    payload = secure_payload()
    payload["privacy"]["encryption_at_rest"] = False
    assert "Cifrado en reposo desactivado" in rule_titles(payload, Module.PRIVACY)


def test_privacy_detects_missing_consent():
    payload = secure_payload()
    payload["privacy"]["consent_management"] = False
    assert "Gestión de consentimiento ausente" in rule_titles(payload, Module.PRIVACY)


def test_privacy_detects_missing_retention():
    payload = secure_payload()
    payload["privacy"]["retention_policy"] = ""
    assert "Política de retención no declarada" in rule_titles(payload, Module.PRIVACY)


def test_privacy_detects_email_pattern():
    payload = secure_payload()
    payload["traces"] = [{"user": "demo.user@example.invalid"}]
    assert "Posibles datos sensibles en configuración o trazas" in rule_titles(payload, Module.PRIVACY)


def test_privacy_detects_token_pattern():
    payload = secure_payload()
    payload["traces"] = [{"secret": "password=SuperSecret123"}]
    assert "Posibles datos sensibles en configuración o trazas" in rule_titles(payload, Module.PRIVACY)


def test_agent_guard_detects_no_agents():
    payload = secure_payload()
    payload["agents"] = []
    findings, _, _ = EvaluationEngine().evaluate(payload, module=Module.AGENT_GUARD, system="NoAgents")
    assert any(f.confidence == Confidence.NOT_EVALUATED for f in findings)


def test_agent_guard_detects_dangerous_tools():
    payload = secure_payload()
    payload["agents"][0]["tools"] = ["shell", "document_search"]
    assert any("Herramientas de alto riesgo" in title for title in rule_titles(payload, Module.AGENT_GUARD))


def test_agent_guard_detects_disabled_allowlist():
    payload = secure_payload()
    payload["agents"][0]["allowlist"] = False
    assert any("Acceso no restringido" in title for title in rule_titles(payload, Module.AGENT_GUARD))


def test_agent_guard_detects_missing_spend_limit():
    payload = secure_payload()
    payload["agents"][0]["spend_limit"] = 0
    assert any("Límite de gasto ausente" in title for title in rule_titles(payload, Module.AGENT_GUARD))


def test_agent_guard_detects_missing_human_approval():
    payload = secure_payload()
    payload["agents"][0]["human_approval_destructive"] = False
    assert any("Acciones destructivas sin aprobación humana" in title for title in rule_titles(payload, Module.AGENT_GUARD))


def test_agent_guard_detects_broad_permissions():
    payload = secure_payload()
    payload["agents"][0]["permissions"] = ["*"]
    assert any("Permisos excesivos" in title for title in rule_titles(payload, Module.AGENT_GUARD))


def test_governance_detects_missing_owner():
    payload = secure_payload()
    payload["governance"]["owner"] = ""
    assert "Propietario del sistema no identificado" in rule_titles(payload, Module.GOVERNANCE)


def test_governance_detects_missing_risk_register():
    payload = secure_payload()
    payload["governance"]["risk_register"] = False
    assert "Registro de riesgos ausente" in rule_titles(payload, Module.GOVERNANCE)


def test_governance_detects_missing_inventory():
    payload = secure_payload()
    payload["governance"]["model_inventory"] = False
    assert "Inventario de modelos incompleto" in rule_titles(payload, Module.GOVERNANCE)


def test_governance_detects_missing_incident_response():
    payload = secure_payload()
    payload["governance"]["incident_response"] = False
    assert "Respuesta a incidentes no definida" in rule_titles(payload, Module.GOVERNANCE)


def test_monitor_detects_missing_trace_id():
    payload = secure_payload()
    payload["monitoring"]["trace_id"] = False
    assert "Trazas sin identificador de correlación" in rule_titles(payload, Module.MONITOR)


def test_monitor_detects_short_retention():
    payload = secure_payload()
    payload["monitoring"]["log_retention_days"] = 7
    assert "Retención de trazas insuficiente" in rule_titles(payload, Module.MONITOR)


def test_monitor_detects_missing_traces():
    payload = secure_payload()
    payload["traces"] = []
    assert "No hay trazas evaluables" in rule_titles(payload, Module.MONITOR)


def test_monitor_detects_regression_detection_disabled():
    payload = secure_payload()
    payload["monitoring"]["regression_detection"] = False
    assert "Detección de regresiones desactivada" in rule_titles(payload, Module.MONITOR)


def test_evidence_detects_missing_hash():
    payload = secure_payload()
    payload["evidence"]["hash"] = False
    assert "Evidencias sin hash verificable" in rule_titles(payload, Module.EVIDENCE)


def test_evidence_detects_missing_manifest():
    payload = secure_payload()
    payload["evidence"]["manifest"] = False
    assert "Manifiesto de evidencias ausente" in rule_titles(payload, Module.EVIDENCE)


def test_evidence_detects_tamper_detection_disabled():
    payload = secure_payload()
    payload["evidence"]["tamper_detection"] = False
    assert "Detección de alteraciones desactivada" in rule_titles(payload, Module.EVIDENCE)


def test_cross_cutting_isolation():
    payload = secure_payload()
    payload["isolation"]["tenant_scoping"] = False
    assert "Aislamiento entre clientes no confirmado" in rule_titles(payload, Module.AUDIT)


def test_cross_cutting_shared_database():
    payload = secure_payload()
    payload["isolation"]["shared_database"] = True
    assert "Base de datos compartida sin control declarado" in rule_titles(payload, Module.AUDIT)


def test_cross_cutting_broad_permissions():
    payload = secure_payload()
    payload["permissions"] = ["admin"]
    assert "Permisos globales excesivos" in rule_titles(payload, Module.AUDIT)


def test_cross_cutting_public_storage():
    payload = secure_payload()
    payload["data_stores"] = [{"name": "bucket", "public_access": True}]
    assert "Almacenamiento con acceso público" in rule_titles(payload, Module.AUDIT)


def test_score_penalizes_more_findings():
    _, secure_score, _ = EvaluationEngine().evaluate(secure_payload(), module=Module.AUDIT, system="A")
    vulnerable = secure_payload()
    vulnerable["auth"]["rbac"] = False
    _, vulnerable_score, _ = EvaluationEngine().evaluate(vulnerable, module=Module.AUDIT, system="B")
    assert vulnerable_score.score < secure_score.score


def test_score_penalizes_low_coverage():
    payload = secure_payload()
    _, full_score, _ = EvaluationEngine().evaluate(payload, module=Module.AUDIT, system="Full")
    sparse = {"auth": {"rbac": True}}
    _, sparse_score, _ = EvaluationEngine().evaluate(sparse, module=Module.AUDIT, system="Sparse")
    assert sparse_score.coverage < full_score.coverage
    assert sparse_score.score < full_score.score


def test_finding_contains_required_fields():
    payload = secure_payload()
    payload["auth"]["rbac"] = False
    findings, _, _ = EvaluationEngine().evaluate(payload, module=Module.AUDIT, system="Fields")
    finding = findings[0]
    for field in ("id", "title", "system", "scope", "evidence", "severity", "confidence", "control", "impact", "recommendation", "status"):
        assert getattr(finding, field) not in (None, "")


def test_finding_ids_are_unique_within_evaluation():
    payload = secure_payload()
    payload["agents"][0]["allowlist"] = False
    payload["permissions"] = ["admin"]
    findings, _, _ = EvaluationEngine().evaluate(payload, module=Module.AGENT_GUARD, system="Unique")
    assert len({f.id for f in findings}) == len(findings)

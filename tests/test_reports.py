from __future__ import annotations

import json
import zipfile

from app.engine import EvaluationEngine
from app.models import Module
from app.reports import generate_all


def sample():
    payload = {
        "inventory": [{"system": "Demo", "model": "M"}],
        "auth": {"rbac": False},
        "privacy": {"masking": False, "encryption_at_rest": False, "data_classification": "internal", "consent_management": True, "retention_policy": "12 months"},
        "agents": [{"name": "Agent", "tools": ["shell"], "allowlist": False, "spend_limit": 0, "human_approval_destructive": False, "permissions": ["*"]}],
        "governance": {"owner": "Owner", "risk_register": True, "model_inventory": True, "incident_response": True},
        "monitoring": {"trace_id": True, "log_retention_days": 90, "regression_detection": True},
        "evidence": {"hash": True, "manifest": True, "tamper_detection": True},
        "endpoints": [{"path": "/api", "auth": True, "rate_limit": True}],
        "isolation": {"tenant_scoping": True, "shared_database": False},
        "permissions": ["admin"],
        "data_stores": [],
        "security": {"tls_version": "tls1.3", "secrets_manager": True},
        "traces": [],
    }
    findings, score, _ = EvaluationEngine("es").evaluate(payload, module=Module.AUDIT, system="Demo")
    evaluation = {
        "id": "AE-REPORT-1",
        "system": "Demo",
        "performed_at": "2026-12-17T00:00:00Z",
        **score.model_dump(),
    }
    return evaluation, findings


def test_generate_all_creates_five_formats(tmp_path):
    evaluation, findings = sample()
    paths = generate_all(
        evaluation, findings, language="es",
        client={"name": "Cliente Demo"}, project={"name": "Proyecto Demo"}, output_dir=tmp_path,
    )
    assert set(paths) == {"json", "html", "pdf", "xlsx", "sarif"}
    assert all(path.is_file() for path in paths.values())


def test_pdf_has_pdf_header(tmp_path):
    evaluation, findings = sample()
    paths = generate_all(evaluation, findings, language="es", client={"name": "C"}, project={"name": "P"}, output_dir=tmp_path)
    assert paths["pdf"].read_bytes().startswith(b"%PDF")


def test_html_contains_title(tmp_path):
    evaluation, findings = sample()
    paths = generate_all(evaluation, findings, language="en", client={"name": "C"}, project={"name": "P"}, output_dir=tmp_path)
    assert "Defensive AI audit report" in paths["html"].read_text(encoding="utf-8")


def test_json_report_is_valid(tmp_path):
    evaluation, findings = sample()
    paths = generate_all(evaluation, findings, language="pt", client={"name": "C"}, project={"name": "P"}, output_dir=tmp_path)
    payload = json.loads(paths["json"].read_text(encoding="utf-8"))
    assert payload["evaluation"]["id"] == "AE-REPORT-1"
    assert len(payload["findings"]) == len(findings)


def test_sarif_report_is_valid(tmp_path):
    evaluation, findings = sample()
    paths = generate_all(evaluation, findings, language="es", client={"name": "C"}, project={"name": "P"}, output_dir=tmp_path)
    payload = json.loads(paths["sarif"].read_text(encoding="utf-8"))
    assert payload["version"] == "2.1.0"
    assert len(payload["runs"][0]["results"]) == len(findings)


def test_xlsx_is_zip_container(tmp_path):
    evaluation, findings = sample()
    paths = generate_all(evaluation, findings, language="es", client={"name": "C"}, project={"name": "P"}, output_dir=tmp_path)
    assert zipfile.is_zipfile(paths["xlsx"])


def test_reports_support_three_languages(tmp_path):
    evaluation, findings = sample()
    for language in ("es", "pt", "en"):
        paths = generate_all(evaluation, findings, language=language, client={"name": "C"}, project={"name": "P"}, output_dir=tmp_path)
        assert paths["pdf"].stat().st_size > 1000

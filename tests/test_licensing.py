from __future__ import annotations

import os
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app import auth, licensing
from app.main import app

client = TestClient(app)


@pytest.fixture(autouse=True)
def reset_license_state():
    os.environ.pop("AEGIS_LICENSE_KEY", None)
    os.environ.pop("AEGIS_LICENSE_STRICT", None)
    licensing.reset_license(actor="pytest")
    yield
    os.environ.pop("AEGIS_LICENSE_KEY", None)
    os.environ.pop("AEGIS_LICENSE_STRICT", None)
    licensing.reset_license(actor="pytest")


def test_default_evaluation_license_allows_all_features():
    lic = licensing.get_active_license()
    assert lic["valid"] is True
    assert lic["mode"] == "evaluation"
    assert lic["edition"] == "enterprise_evaluation"
    assert lic["features"]["white_label"] is True
    assert lic["features"]["soc_center"] is True
    assert lic["features"]["agent_guard_lab"] is True
    assert lic["features"]["saas_ready"] is True


def test_issue_and_verify_all_three_tiers():
    for tier in ("professional", "business", "enterprise"):
        token = licensing.issue_license_token(tier, f"Org {tier}", days=30)
        res = licensing.verify_license_token(token)
        assert res["valid"] is True
        assert res["edition"] == tier
        assert res["organization"] == f"Org {tier}"
        assert res["days_remaining"] >= 28


def test_tampered_license_token_rejected():
    token = licensing.issue_license_token("enterprise", "Acme Corp", days=30)
    parts = token.split(".")
    tampered = f"{parts[0]}.{parts[1]}.{'A' * len(parts[2])}"
    res = licensing.verify_license_token(tampered)
    assert res["valid"] is False
    assert res["error"] == "LICENSE_INVALID"


def test_malformed_license_token_rejected():
    res = licensing.verify_license_token("NOT-A-VALID-KEY")
    assert res["valid"] is False
    assert res["error"] == "LICENSE_INVALID"


def test_expired_license_token_rejected():
    past = (datetime.now(timezone.utc) - timedelta(days=5)).isoformat(timespec="seconds").replace("+00:00", "Z")
    token = licensing.issue_license_token("enterprise", "Expired Org", expires_at=past)
    res = licensing.verify_license_token(token)
    assert res["valid"] is False
    assert res["error"] == "LICENSE_EXPIRED"


def test_strict_mode_blocks_without_license():
    os.environ["AEGIS_LICENSE_STRICT"] = "1"
    lic = licensing.get_active_license()
    assert lic["valid"] is False
    assert lic["error"] == "LICENSE_REQUIRED"
    response = client.put("/api/branding", json={"brand_name": "Blocked"})
    assert response.status_code == 403


def test_professional_tier_feature_and_quota_enforcement():
    token = licensing.issue_license_token("professional", "Pyme Demo", days=90)
    act = client.post("/api/license/activate", json={"token": token})
    assert act.status_code == 200
    assert act.json()["edition"] == "professional"

    assert client.put("/api/branding", json={"brand_name": "Test Brand"}).status_code == 403
    assert client.post("/api/soc/correlate", json={"client_id": "global", "window_minutes": 10}).status_code == 403
    assert client.post("/api/soc/report?language=es").status_code == 403
    assert client.post(
        "/api/agent-guard/authorize",
        json={"client_id": "CL-PRO", "agent_id": "a1", "tool": "filesystem_read", "operation": "read_file", "arguments": {"path": "public/x.txt"}},
    ).status_code == 403

    # Seeded DB already has >= 3 active clients, Professional allows max_clients=1
    new_client = {
        "id": f"CL-{uuid.uuid4().hex[:8].upper()}",
        "name": f"Quota Test {uuid.uuid4().hex[:6]}",
        "sector": "Tech",
        "country": "ES",
        "contact": "CTO",
        "data_residency": "UE",
    }
    assert client.post("/api/clients", json=new_client).status_code == 403


def test_business_tier_allows_soc_and_lab_but_blocks_white_label():
    token = licensing.issue_license_token("business", "MidCorp", days=90)
    assert client.post("/api/license/activate", json={"token": token}).status_code == 200

    assert client.post("/api/soc/correlate", json={"client_id": "CL-BIZ", "window_minutes": 10}).status_code == 200
    assert client.post(
        "/api/agent-guard/authorize",
        json={"client_id": "CL-BIZ", "agent_id": "a1", "tool": "filesystem_read", "operation": "read_file", "arguments": {"path": "public/x.txt"}},
    ).status_code == 200
    assert client.put("/api/branding", json={"brand_name": "NoWhiteLabel"}).status_code == 403


def test_enterprise_tier_allows_all_and_saas_deployment():
    token = licensing.issue_license_token("enterprise", "GlobalCorp", days=365, deployment="saas_multitenant")
    act = client.post("/api/license/activate", json={"token": token})
    assert act.status_code == 200
    assert act.json()["edition"] == "enterprise"
    assert act.json()["features"]["saas_ready"] is True

    assert client.put("/api/branding", json={"brand_name": "Mario Belmonte Consulting Group"}).status_code == 200
    assert client.post("/api/soc/correlate", json={"client_id": "CL-ENT", "window_minutes": 10}).status_code == 200
    assert client.post(
        "/api/agent-guard/authorize",
        json={"client_id": "CL-ENT", "agent_id": "a1", "tool": "filesystem_read", "operation": "read_file", "arguments": {"path": "public/x.txt"}},
    ).status_code == 200


def test_activate_rejects_expired_and_tampered_via_api():
    past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(timespec="seconds").replace("+00:00", "Z")
    expired = licensing.issue_license_token("business", "OldCorp", expires_at=past)
    assert client.post("/api/license/activate", json={"token": expired}).status_code == 403
    assert client.post("/api/license/activate", json={"token": "AEGIS2.bad.sig"}).status_code == 422


def test_license_activation_requires_admin_when_auth_enabled():
    auth.ensure_default_users()
    username = f"viewer_lic_{uuid.uuid4().hex[:6]}"
    user = auth.create_user(username, "Synthetic!123", role="viewer", client_id="CL-NOVAPAY-001")
    token = auth.create_session(user)
    valid_lic = licensing.issue_license_token("business", "Attempt", days=10)
    os.environ["AEGIS_AUTH_REQUIRED"] = "1"
    try:
        assert client.get("/api/license").status_code == 401
        assert client.get("/api/deployment/architecture").status_code == 401
        assert client.post("/api/license/activate", json={"token": valid_lic}, headers={"X-AEGIS-Token": token}).status_code == 403
        assert client.post("/api/license/reset", headers={"X-AEGIS-Token": token}).status_code == 403
    finally:
        os.environ["AEGIS_AUTH_REQUIRED"] = "0"


def test_deployment_architecture_endpoint():
    res = client.get("/api/deployment/architecture")
    assert res.status_code == 200
    body = res.json()
    assert body["active_mode"] in ("corporate_private", "saas_multitenant")
    assert body["tenant_isolation"]["cross_tenant_block"] is True
    mode_ids = {m["id"] for m in body["supported_modes"]}
    assert mode_ids == {"corporate_private", "saas_multitenant"}


def test_health_exposes_commercial_metadata():
    res = client.get("/health")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "ok"
    assert data["version"] == "2.0.0"
    assert data["release"] == "2.1.0-commercial"
    assert data["deployment_mode"] in ("corporate_private", "saas_multitenant")
    assert "license_edition" in data


def test_license_tier_matrix_exposed():
    res = client.get("/api/license")
    assert res.status_code == 200
    tiers = {t["edition"] for t in res.json()["tiers"]}
    assert tiers == {"professional", "business", "enterprise"}

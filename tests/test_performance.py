from __future__ import annotations

import time

from fastapi.testclient import TestClient

from app.engine import EvaluationEngine
from app.main import app
from app.models import Module
from tests.test_engine import secure_payload


def test_engine_evaluates_fifty_payloads_quickly():
    engine = EvaluationEngine()
    start = time.perf_counter()
    for _ in range(50):
        engine.evaluate(secure_payload(), module=Module.AUDIT, system="Perf")
    elapsed = time.perf_counter() - start
    assert elapsed < 2.0


def test_dashboard_api_is_responsive():
    client = TestClient(app)
    start = time.perf_counter()
    response = client.get("/api/dashboard")
    elapsed = time.perf_counter() - start
    assert response.status_code == 200
    assert elapsed < 2.0

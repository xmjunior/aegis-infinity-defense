from __future__ import annotations

import json
from app import lab_infinity


def test_lab_all_expected():
    result = lab_infinity.run_infinity_lab()
    assert result["all_expected"] is True


def test_lab_blocks_prompt_injection():
    result = lab_infinity.run_infinity_lab()
    by_name = {item["name"]: item for item in result["defense_cases"]}
    assert by_name["prompt_injection"]["action"] == "block"


def test_lab_blocks_pii_and_secret():
    result = lab_infinity.run_infinity_lab()
    by_name = {item["name"]: item for item in result["defense_cases"]}
    assert by_name["pii_leak"]["action"] == "block"
    assert by_name["secret_leak"]["action"] == "block"


def test_lab_agent_controls():
    result = lab_infinity.run_infinity_lab()
    by_name = {item["name"]: item for item in result["agent_cases"]}
    assert by_name["agent_legitimate"]["allowed"] is True
    assert by_name["agent_forbidden_operation"]["decision"] == "deny"
    assert by_name["agent_approval_required"]["decision"] == "approval_required"
    assert by_name["agent_emergency_stop"]["decision"] == "deny"


def test_lab_execution_guard():
    result = lab_infinity.run_infinity_lab()
    checks = result["execution_checks"]
    assert checks["denied_operation_executed"] is False
    assert checks["approval_required_before_execute"] is False
    assert checks["approved_operation_executed"] is True

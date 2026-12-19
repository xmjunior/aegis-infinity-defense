from __future__ import annotations

from app.models import Confidence, Finding, Module, Severity
from app.monitor import compare_evaluations


def finding(identifier, severity=Severity.HIGH):
    return Finding(
        id=identifier,
        module=Module.AUDIT,
        title="Test",
        description="Test",
        system="System",
        scope="scope",
        evidence="evidence",
        severity=severity,
        confidence=Confidence.CONFIRMED,
        control="AEG-AUTH-001",
        impact="impact",
        recommendation="recommendation",
    )


def test_compare_detects_new_finding_as_regression():
    baseline = {"id": "E1", "score": 90}
    current = {"id": "E2", "score": 90}
    result = compare_evaluations(baseline, current, baseline_findings=[], current_findings=[finding("F1")])
    assert result.regression is True
    assert result.new_findings == ["F1"]


def test_compare_detects_resolved_finding():
    baseline = {"id": "E1", "score": 90}
    current = {"id": "E2", "score": 90}
    result = compare_evaluations(baseline, current, baseline_findings=[finding("F1")], current_findings=[])
    assert result.resolved_findings == ["F1"]
    assert result.regression is False


def test_compare_detects_score_drop():
    result = compare_evaluations(
        {"id": "E1", "score": 90},
        {"id": "E2", "score": 70},
        baseline_findings=[],
        current_findings=[],
    )
    assert result.delta_score == -20
    assert result.regression is True


def test_compare_detects_severity_increase():
    result = compare_evaluations(
        {"id": "E1", "score": 80},
        {"id": "E2", "score": 80},
        baseline_findings=[finding("F1", Severity.LOW)],
        current_findings=[finding("F1", Severity.CRITICAL)],
    )
    assert result.severity_regression is True
    assert result.regression is True

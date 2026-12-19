from __future__ import annotations

from typing import Any

from .models import ComparisonResult, Finding, utc_now


SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def finding_key(finding: Finding) -> str:
    control = str(finding.control).split(" · ")[0].strip()
    return f"{control}|{finding.title}|{finding.scope}"


def compare_evaluations(
    baseline: dict[str, Any],
    current: dict[str, Any],
    *,
    baseline_findings: list[Finding],
    current_findings: list[Finding],
) -> ComparisonResult:
    baseline_by_key = {finding_key(finding): finding for finding in baseline_findings}
    current_by_key = {finding_key(finding): finding for finding in current_findings}
    new_keys = sorted(set(current_by_key) - set(baseline_by_key))
    resolved_keys = sorted(set(baseline_by_key) - set(current_by_key))
    persistent_keys = sorted(set(baseline_by_key) & set(current_by_key))
    new_ids = [current_by_key[key].id for key in new_keys]
    resolved_ids = [baseline_by_key[key].id for key in resolved_keys]
    persistent_ids = [current_by_key[key].id for key in persistent_keys]
    delta = int(current.get("score", 0)) - int(baseline.get("score", 0))
    coverage_delta = int(current.get("coverage", 0)) - int(baseline.get("coverage", 0))
    configuration_changed = str(baseline.get("input_digest", "")) != str(current.get("input_digest", ""))

    baseline_severity = {finding_key(finding): SEVERITY_ORDER[finding.severity.value] for finding in baseline_findings}
    current_severity = {finding_key(finding): SEVERITY_ORDER[finding.severity.value] for finding in current_findings}
    severity_regression = any(
        current_severity.get(key, 0) > baseline_severity.get(key, 0)
        for key in set(baseline_by_key) & set(current_by_key)
    )
    new_critical = sum(1 for key in new_keys if current_by_key[key].severity.value == "critical")
    corrected_with_evidence = len(resolved_ids) if coverage_delta >= 0 else 0
    regression = delta < 0 or bool(new_ids) or severity_regression or coverage_delta < -10
    return ComparisonResult(
        baseline_id=str(baseline.get("id", "")),
        current_id=str(current.get("id", "")),
        delta_score=delta,
        new_findings=new_ids,
        resolved_findings=resolved_ids,
        regression=regression,
        severity_regression=severity_regression,
        persistent_findings=persistent_ids,
        coverage_delta=coverage_delta,
        configuration_changed=configuration_changed,
        new_critical=new_critical,
        corrected_with_evidence=corrected_with_evidence,
        performed_at=utc_now(),
    )
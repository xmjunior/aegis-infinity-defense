"""AEGIS Trust Index (ATI-1.0) methodology, versioned and reproducible."""

from __future__ import annotations

from typing import Any

from .controls import CONTROLS
from .models import Finding, RiskScore, Severity


METHODOLOGY_VERSION = "ATI-1.0"
CONTROL_CATALOG_VERSION = "AEGIS-CONTROLS-2026.12"

DIMENSIONS: list[dict[str, Any]] = [
    {"id": "info_protection", "name": "Protección de información", "weight": 0.15, "controls": ["AEG-PRIV-001", "AEG-PRIV-002", "AEG-PRIV-003"]},
    {"id": "access_control", "name": "Control de accesos", "weight": 0.15, "controls": ["AEG-AUTH-001", "AEG-AUTH-002", "AEG-ISO-001", "AEG-ISO-002"]},
    {"id": "agent_security", "name": "Seguridad de agentes", "weight": 0.15, "controls": ["AEG-AGENT-001", "AEG-AGENT-002", "AEG-AGENT-003"]},
    {"id": "governance", "name": "Gobernanza", "weight": 0.15, "controls": ["AEG-GOV-001", "AEG-GOV-002", "AEG-GOV-003", "AEG-GOV-004"]},
    {"id": "human_oversight", "name": "Supervisión humana", "weight": 0.10, "controls": ["AEG-AGENT-003", "AEG-GOV-002"]},
    {"id": "traceability", "name": "Trazabilidad", "weight": 0.10, "controls": ["AEG-MON-001", "AEG-EVID-001", "AEG-EVID-002"]},
    {"id": "resilience", "name": "Resiliencia", "weight": 0.10, "controls": ["AEG-MON-002", "AEG-GOV-004", "AEG-EVID-002"]},
    {"id": "coverage", "name": "Cobertura de evaluación", "weight": 0.10, "controls": []},
]

WEIGHTS = {Severity.CRITICAL: 25, Severity.HIGH: 15, Severity.MEDIUM: 8, Severity.LOW: 3, Severity.INFO: 0}


def _control_prefix(control: str) -> str:
    return str(control).split(" · ")[0].strip()


def _finding_control_ids(finding: Finding) -> set[str]:
    return {_control_prefix(finding.control)}


def _status_weight(finding: Finding) -> float:
    if finding.status in {"mitigated", "false_positive"}:
        return 0.0
    if finding.status == "accepted":
        return 0.5
    return 1.0


def _is_active(finding: Finding) -> bool:
    return finding.status in {"open", "in_progress"}


def _dimension_findings(findings: list[Finding], dimension: dict[str, Any]) -> list[Finding]:
    controls = set(dimension["controls"])
    if dimension["id"] == "human_oversight":
        keywords = ("aprobación humana", "supervisión", "humana", "explicabilidad", "safety")
        return [finding for finding in findings if (_finding_control_ids(finding) & controls) or any(keyword in finding.title.lower() for keyword in keywords)]
    if dimension["id"] == "resilience":
        keywords = ("incidente", "retención", "regresión", "recuperación", "disponibilidad", "límite")
        return [finding for finding in findings if (_finding_control_ids(finding) & controls) or any(keyword in finding.title.lower() for keyword in keywords)]
    return [finding for finding in findings if _finding_control_ids(finding) & controls]


def _confidence(coverage: int, not_evaluated: int) -> str:
    if coverage >= 80 and not_evaluated <= 1:
        return "alta"
    if coverage >= 50:
        return "media"
    return "baja"


def compute_trust_index(findings: list[Finding], score: RiskScore, payload: dict[str, Any]) -> dict[str, Any]:
    dimensions: list[dict[str, Any]] = []
    weighted_total = 0.0
    total_controls = 0
    total_not_evaluated = 0
    for dimension in DIMENSIONS:
        if dimension["id"] == "coverage":
            related: list[Finding] = []
            active = []
            controls_evaluated = max(0, total_controls - total_not_evaluated)
            not_evaluated = total_not_evaluated
            value = score.coverage
            critical_dimension = False
            eval_ratio = score.coverage / 100
        else:
            related = _dimension_findings(findings, dimension)
            active = [finding for finding in related if _is_active(finding)]
            penalty = sum(WEIGHTS[finding.severity] * _status_weight(finding) for finding in related)
            raw = max(0, 100 - penalty)
            not_evaluated = len({_control_prefix(finding.control) for finding in related if finding.confidence.value == "not_evaluated"})
            controls_evaluated = max(0, len(dimension["controls"]) - not_evaluated)
            eval_ratio = controls_evaluated / len(dimension["controls"]) if dimension["controls"] else 1.0
            value = int(raw * (0.55 + 0.45 * (score.coverage / 100)) * eval_ratio)
            critical_dimension = any(finding.severity == Severity.CRITICAL and _is_active(finding) for finding in related)
            if critical_dimension:
                value = min(value, 49)
            total_controls += len(dimension["controls"])
            total_not_evaluated += not_evaluated
        dimensions.append({
            "id": dimension["id"],
            "name": dimension["name"],
            "weight": dimension["weight"],
            "score": value,
            "controls_evaluated": controls_evaluated,
            "findings": len(active),
            "evidence": len(related),
            "limitations": "Evaluación determinista local; requiere revisión humana y evidencia adicional cuando proceda.",
            "confidence": _confidence(score.coverage, not_evaluated),
            "critical_active": bool(critical_dimension) if dimension["id"] != "coverage" else False,
            "status_cap_applied": bool(critical_dimension and value == 49) if dimension["id"] != "coverage" else False,
        })
        weighted_total += value * dimension["weight"]

    index = int(round(weighted_total))
    open_critical = sum(1 for finding in findings if finding.severity == Severity.CRITICAL and _is_active(finding))
    critical_present = open_critical > 0
    if critical_present:
        index = min(index, 59)
    if score.coverage < 40:
        index = min(index, 49)
    grade = "A" if index >= 90 else "B" if index >= 75 else "C" if index >= 60 else "D" if index >= 45 else "E"
    return {
        "methodology": "AEGIS Trust Index",
        "version": METHODOLOGY_VERSION,
        "control_catalog_version": CONTROL_CATALOG_VERSION,
        "index": index,
        "grade": grade,
        "critical_present": critical_present,
        "open_critical": open_critical,
        "active_findings": sum(1 for finding in findings if _is_active(finding)),
        "coverage": score.coverage,
        "dimensions": dimensions,
        "status_policy": "Abierto/en progreso cuentan al 100%; aceptado al 50%; mitigado/falso positivo al 0%.",
        "disclaimer": "Índice propio de evaluación defensiva. No es certificación independiente ni garantía absoluta de seguridad.",
    }
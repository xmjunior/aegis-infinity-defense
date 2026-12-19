"""Remediation planning and safe re-evaluation workflow."""

from __future__ import annotations

from typing import Any

from .models import Finding


def remediation_plan(findings: list[Finding]) -> dict[str, Any]:
    items = []
    for finding in findings:
        items.append({
            "finding_id": finding.id,
            "title": finding.title,
            "severity": finding.severity.value,
            "priority": finding.priority,
            "owner_suggestion": finding.owner_suggestion,
            "effort_estimate": finding.effort_estimate,
            "technical_explanation": finding.description,
            "business_impact": finding.impact,
            "evidence": finding.evidence,
            "recommendation": finding.recommendation,
            "acceptance_criteria": finding.acceptance_criteria,
            "revalidation_procedure": finding.revalidation_procedure,
            "status": finding.status,
        })
    return {
        "schema": "aegis-remediation-plan/1",
        "total": len(items),
        "items": items,
        "workflow": [
            "Evaluación inicial",
            "Hallazgo y evidencia",
            "Plan de corrección",
            "Revisión humana",
            "Reevaluación con la misma metodología",
            "Evidencia comparativa",
        ],
        "guardrail": "El sistema no modifica automáticamente sistemas del cliente ni marca un riesgo como corregido por desaparición en una evaluación incompleta.",
    }
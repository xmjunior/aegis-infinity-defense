from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field


Language = Literal["es", "pt", "en"]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(str, Enum):
    CONFIRMED = "confirmed"
    POTENTIAL = "potential"
    NOT_EVALUATED = "not_evaluated"
    CONTROL_PASSED = "control_passed"


class Module(str, Enum):
    AUDIT = "audit"
    PRIVACY = "privacy"
    AGENT_GUARD = "agent_guard"
    GOVERNANCE = "governance"
    EVIDENCE = "evidence"
    MONITOR = "monitor"


class Client(BaseModel):
    id: str
    name: str
    sector: str
    country: str
    contact: str
    data_residency: str
    created_at: str = Field(default_factory=utc_now)
    active: bool = True
    notes: str = ""


class Project(BaseModel):
    id: str
    client_id: str
    name: str
    scope: str
    owner: str
    environment: str = "production"
    created_at: str = Field(default_factory=utc_now)
    active: bool = True


class AIInventory(BaseModel):
    id: str
    project_id: str
    system: str
    version: str
    model: str
    provider: str
    tools: list[str] = Field(default_factory=list)
    data_stores: list[str] = Field(default_factory=list)
    integrations: list[str] = Field(default_factory=list)
    owner: str
    environment: str = "production"
    criticality: Literal["low", "medium", "high", "critical"] = "high"
    created_at: str = Field(default_factory=utc_now)


class Finding(BaseModel):
    id: str
    module: Module
    title: str
    description: str
    system: str
    scope: str
    evidence: str
    severity: Severity
    confidence: Confidence
    control: str
    impact: str
    recommendation: str
    status: Literal["open", "in_progress", "mitigated", "accepted", "false_positive"] = "open"
    likelihood: int = 3
    impact_level: int = 3
    priority: str = "P2"
    owner_suggestion: str = "CISO Office"
    effort_estimate: str = "1-2 días"
    acceptance_criteria: str = ""
    revalidation_procedure: str = ""
    created_at: str = Field(default_factory=utc_now)
    updated_at: str = Field(default_factory=utc_now)


class RiskScore(BaseModel):
    score: int
    grade: str
    coverage: int
    weighted_risk: int
    critical: int
    high: int
    medium: int
    low: int
    info: int


class EvaluationResult(BaseModel):
    id: str
    project_id: str
    system: str
    module: Module
    performed_at: str
    input_digest: str
    score: RiskScore
    findings: list[Finding]
    summary: dict[str, Any]
    evidence_path: str
    manifest_path: str


class EvaluationRequest(BaseModel):
    project_id: str
    system: str
    module: Module
    payload: dict[str, Any]
    language: Language = "es"
    sector_profile: str = "generic"


class ComparisonResult(BaseModel):
    baseline_id: str
    current_id: str
    delta_score: int
    new_findings: list[str]
    resolved_findings: list[str]
    regression: bool
    severity_regression: bool
    persistent_findings: list[str] = Field(default_factory=list)
    coverage_delta: int = 0
    configuration_changed: bool = False
    new_critical: int = 0
    corrected_with_evidence: int = 0
    performed_at: str = Field(default_factory=utc_now)


class EvidenceManifest(BaseModel):
    manifest_id: str
    created_at: str
    files: dict[str, str]
    total_bytes: int
    algorithm: str = "SHA-256"
    verified: bool = True

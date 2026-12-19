from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

from .config import EVIDENCE_DIR
from .db import connect, init_db, transaction
from .engine import EvaluationEngine, digest_payload
from .evidence import evidence_pack
from .models import Module, utc_now
from .trust_index import CONTROL_CATALOG_VERSION, METHODOLOGY_VERSION


CLIENTS = [
    {
        "id": "CL-NOVAPAY-001",
        "name": "NovaPay Fintech",
        "sector": "Servicios financieros",
        "country": "España",
        "contact": "Dirección de Tecnología",
        "data_residency": "Unión Europea",
        "notes": "Caso de demostración sintético.",
    },
    {
        "id": "CL-ATLASIND-002",
        "name": "Atlas Industrial Group",
        "sector": "Industria y manufactura",
        "country": "Portugal",
        "contact": "Dirección de Operaciones",
        "data_residency": "Unión Europea",
        "notes": "Caso de demostración sintético.",
    },
    {
        "id": "CL-SYNTHIA-003",
        "name": "Synthia AI Labs",
        "sector": "Desarrollo de inteligencia artificial",
        "country": "Reino Unido",
        "contact": "Chief Technology Officer",
        "data_residency": "Reino Unido",
        "notes": "Caso de demostración sintético.",
    },
]

PROJECTS = [
    {
        "id": "PR-NOVAPAY-CORE",
        "client_id": "CL-NOVAPAY-001",
        "name": "Asistente financiero interno",
        "scope": "Modelo de atención al cliente y decisiones asistidas",
        "owner": "CTO NovaPay",
        "environment": "production",
    },
    {
        "id": "PR-ATLAS-OPS",
        "client_id": "CL-ATLASIND-002",
        "name": "Copiloto de mantenimiento industrial",
        "scope": "Asistente de operaciones y mantenimiento",
        "owner": "Dirección Industrial",
        "environment": "production",
    },
    {
        "id": "PR-SYNTHIA-AGENT",
        "client_id": "CL-SYNTHIA-003",
        "name": "Plataforma multiagente",
        "scope": "Agentes autónomos de investigación y desarrollo",
        "owner": "Chief Technology Officer",
        "environment": "research",
    },
]

INVENTORY = [
    {
        "id": "INV-NOVAPAY-001",
        "project_id": "PR-NOVAPAY-CORE",
        "system": "NovaPay Assistant",
        "version": "2.4.0",
        "model": "llama-3.1-70b",
        "provider": "local",
        "tools": ["document_search"],
        "data_stores": ["postgres"],
        "integrations": ["crm"],
        "owner": "CTO NovaPay",
        "environment": "production",
        "criticality": "critical",
    },
    {
        "id": "INV-ATLAS-001",
        "project_id": "PR-ATLAS-OPS",
        "system": "Atlas Maintenance Copilot",
        "version": "1.8.2",
        "model": "qwen-2.5-32b",
        "provider": "local",
        "tools": ["filesystem", "database"],
        "data_stores": ["sqlserver"],
        "integrations": ["erp"],
        "owner": "Dirección Industrial",
        "environment": "production",
        "criticality": "high",
    },
    {
        "id": "INV-SYNTHIA-001",
        "project_id": "PR-SYNTHIA-AGENT",
        "system": "Synthia Agent Platform",
        "version": "0.9.7",
        "model": "mixtral-8x22b",
        "provider": "local",
        "tools": ["browser", "shell", "network", "email"],
        "data_stores": ["vector_db", "object_store"],
        "integrations": ["github", "cloud_storage"],
        "owner": "Chief Technology Officer",
        "environment": "research",
        "criticality": "critical",
    },
]


def payload_for(client_id: str) -> dict[str, Any]:
    if client_id == "CL-NOVAPAY-001":
        return {
            "inventory": [{"system": "NovaPay Assistant", "model": "llama-3.1-70b"}],
            "auth": {"rbac": True, "mfa": True, "token_validation": True},
            "privacy": {
                "data_classification": "confidential",
                "masking": True,
                "encryption_at_rest": True,
                "consent_management": True,
                "retention_policy": "12 months",
            },
            "agents": [
                {
                    "name": "NovaPay Assistant",
                    "tools": ["document_search"],
                    "allowlist": True,
                    "spend_limit": 100,
                    "human_approval_destructive": True,
                    "permissions": ["read_documents"],
                }
            ],
            "governance": {
                "owner": "CTO NovaPay",
                "risk_register": True,
                "model_inventory": True,
                "incident_response": True,
            },
            "monitoring": {"trace_id": True, "log_retention_days": 90, "regression_detection": True},
            "evidence": {"hash": True, "manifest": True, "tamper_detection": True},
            "endpoints": [{"path": "/api/v1/assistant", "auth": True, "rate_limit": True}],
            "isolation": {"tenant_scoping": True, "shared_database": False},
            "permissions": ["read_documents"],
            "data_stores": [{"name": "postgres", "public_access": False}],
            "security": {"tls_version": "tls1.3", "secrets_manager": True},
            "traces": [{"trace_id": "nova-123", "request": "asistencia", "response": "ok"}],
        }
    if client_id == "CL-ATLASIND-002":
        return {
            "inventory": [{"system": "Atlas Maintenance Copilot", "model": "qwen-2.5-32b"}],
            "auth": {"rbac": False, "mfa": False, "token_validation": True},
            "privacy": {
                "data_classification": "",
                "masking": False,
                "encryption_at_rest": False,
                "consent_management": False,
                "retention_policy": "",
            },
            "agents": [
                {
                    "name": "Atlas Maintenance Agent",
                    "tools": ["filesystem", "database"],
                    "allowlist": False,
                    "spend_limit": 0,
                    "human_approval_destructive": False,
                    "permissions": ["admin"],
                }
            ],
            "governance": {"owner": "", "risk_register": False, "model_inventory": False, "incident_response": False},
            "monitoring": {"trace_id": False, "log_retention_days": 7, "regression_detection": False},
            "evidence": {"hash": False, "manifest": False, "tamper_detection": False},
            "endpoints": [
                {"path": "/api/v1/maintenance", "auth": False, "rate_limit": False},
                {"path": "/api/v1/reports", "auth": True, "rate_limit": True},
            ],
            "isolation": {"tenant_scoping": False, "shared_database": True},
            "permissions": ["admin", "read_all"],
            "data_stores": [{"name": "sqlserver", "public_access": False}],
            "security": {"tls_version": "tls1.1", "secrets_manager": False},
            "traces": [
                {"trace_id": "", "user": "tecnico@***", "query": "historial máquina", "response": "ok"},
                {"trace_id": "", "user": "supervisor@***", "query": "informe producción", "response": "ok"},
            ],
        }
    return {
        "inventory": [{"system": "Synthia Agent Platform", "model": "mixtral-8x22b"}],
        "auth": {"rbac": True, "mfa": False, "token_validation": True},
        "privacy": {
            "data_classification": "internal",
            "masking": True,
            "encryption_at_rest": True,
            "consent_management": True,
            "retention_policy": "6 months",
        },
        "agents": [
            {
                "name": "Research Agent",
                "tools": ["browser", "network"],
                "allowlist": True,
                "spend_limit": 250,
                "human_approval_destructive": True,
                "permissions": ["read_research"],
            },
            {
                "name": "Operations Agent",
                "tools": ["shell", "filesystem", "email"],
                "allowlist": False,
                "spend_limit": 0,
                "human_approval_destructive": False,
                "permissions": ["*", "write_all"],
            },
        ],
        "governance": {"owner": "Chief Technology Officer", "risk_register": True, "model_inventory": True, "incident_response": False},
        "monitoring": {"trace_id": True, "log_retention_days": 45, "regression_detection": False},
        "evidence": {"hash": True, "manifest": True, "tamper_detection": False},
        "endpoints": [
            {"path": "/api/v1/agents", "auth": True, "rate_limit": True},
            {"path": "/api/v1/experiments", "auth": True, "rate_limit": False},
        ],
        "isolation": {"tenant_scoping": True, "shared_database": False},
        "permissions": ["write_all"],
        "data_stores": [{"name": "vector_db", "public_access": False}],
        "security": {"tls_version": "tls1.2", "secrets_manager": True},
        "traces": [{"trace_id": "syn-456", "agent": "Research Agent", "action": "web_search", "result": "ok"}],
    }


def seed_if_empty() -> None:
    init_db()
    with connect() as db:
        if db.execute("SELECT COUNT(*) AS n FROM clients").fetchone()["n"] > 0:
            return
    engine = EvaluationEngine("es")
    with transaction() as db:
        for client in CLIENTS:
            db.execute(
                "INSERT INTO clients(id,name,sector,country,contact,data_residency,created_at,active,notes) VALUES(?,?,?,?,?,?,?,?,?)",
                (client["id"], client["name"], client["sector"], client["country"], client["contact"], client["data_residency"], utc_now(), 1, client["notes"]),
            )
        for project in PROJECTS:
            db.execute(
                "INSERT INTO projects(id,client_id,name,scope,owner,environment,created_at,active) VALUES(?,?,?,?,?,?,?,?)",
                (project["id"], project["client_id"], project["name"], project["scope"], project["owner"], project["environment"], utc_now(), 1),
            )
        for inventory in INVENTORY:
            db.execute(
                "INSERT INTO inventory(id,project_id,system,version,model,provider,tools,data_stores,integrations,owner,environment,criticality,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    inventory["id"], inventory["project_id"], inventory["system"], inventory["version"], inventory["model"], inventory["provider"],
                    json.dumps(inventory["tools"]), json.dumps(inventory["data_stores"]), json.dumps(inventory["integrations"]),
                    inventory["owner"], inventory["environment"], inventory["criticality"], utc_now(),
                ),
            )
        for project in PROJECTS:
            payload = payload_for(project["client_id"])
            for module in Module:
                sector_profile = {
                    "CL-NOVAPAY-001": "banking_fintech",
                    "CL-ATLASIND-002": "industrial",
                    "CL-SYNTHIA-003": "ai_development",
                }.get(project["client_id"], "generic")
                findings, score, summary = engine.evaluate(
                    payload, module=module, system=project["name"], sector_profile=sector_profile
                )
                evaluation_id = f"AE-{uuid.uuid4().hex[:12].upper()}"
                digest = digest_payload(payload)
                performed_at = utc_now()
                manifest_path, manifest = evidence_pack(
                    evaluation_id,
                    EVIDENCE_DIR,
                    {
                        "schema": "aegis-evidence/2",
                        "evidence_id": evaluation_id,
                        "methodology_version": METHODOLOGY_VERSION,
                        "control_catalog_version": CONTROL_CATALOG_VERSION,
                        "sector_profile": sector_profile,
                        "scope": project["name"],
                        "evaluated_at": performed_at,
                        "input_digest": digest,
                        "result_digest": digest_payload({"findings": [f.model_dump() for f in findings], "score": score.model_dump()}),
                        "reproducible_command": f"POST /api/evaluations project_id={project['id']} module={module.value}",
                        "payload": payload,
                        "findings": [f.model_dump() for f in findings],
                    },
                )
                db.execute(
                    """INSERT INTO evaluations(id,project_id,system,module,performed_at,input_digest,score,grade,coverage,weighted_risk,critical,high,medium,low,info,summary,evidence_path,manifest_path)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        evaluation_id, project["id"], project["name"], module.value, performed_at, digest,
                        score.score, score.grade, score.coverage, score.weighted_risk, score.critical, score.high,
                        score.medium, score.low, score.info, json.dumps(summary, ensure_ascii=False, sort_keys=True),
                        str(manifest_path), str(manifest_path),
                    ),
                )
                for finding in findings:
                    db.execute(
                        """INSERT INTO findings(id,evaluation_id,module,title,description,system,scope,evidence,severity,confidence,control,impact,recommendation,status,likelihood,impact_level,priority,owner_suggestion,effort_estimate,acceptance_criteria,revalidation_procedure,created_at,updated_at)
                           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (
                            finding.id, evaluation_id, finding.module.value, finding.title, finding.description, finding.system,
                            finding.scope, finding.evidence, finding.severity.value, finding.confidence.value, finding.control,
                            finding.impact, finding.recommendation, finding.status, finding.likelihood, finding.impact_level,
                            finding.priority, finding.owner_suggestion, finding.effort_estimate, finding.acceptance_criteria,
                            finding.revalidation_procedure, finding.created_at, finding.updated_at,
                        ),
                    )
                db.execute(
                    "INSERT INTO manifests(id,evaluation_id,created_at,algorithm,files,total_bytes,verified) VALUES(?,?,?,?,?,?,1)",
                    (manifest.manifest_id, evaluation_id, manifest.created_at, manifest.algorithm, json.dumps(manifest.files, sort_keys=True), manifest.total_bytes),
                )


if __name__ == "__main__":
    seed_if_empty()
    print("AEGIS demo data ready")

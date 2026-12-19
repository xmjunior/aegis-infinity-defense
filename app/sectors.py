"""Sector editions for AEGIS-TRACE AI Enterprise (single engine, sector profiles)."""

from __future__ import annotations

from typing import Any


SECTOR_PROFILES: dict[str, dict[str, Any]] = {
    "generic": {
        "id": "generic",
        "name": "AEGIS Enterprise Generic",
        "terminology": "Sistema de IA",
        "focus": ["control de accesos", "privacidad", "gobernanza", "trazabilidad"],
        "priority_controls": ["AEG-AUTH-001", "AEG-PRIV-002", "AEG-GOV-001"],
        "report_intro": "Evaluación defensiva transversal de sistemas de inteligencia artificial.",
        "extra_rules": [],
    },
    "banking_fintech": {
        "id": "banking_fintech",
        "name": "AEGIS BANKING & FINTECH",
        "terminology": "Servicio financiero basado en IA",
        "focus": ["segregación de funciones", "trazabilidad transaccional", "riesgo de modelo", "residencia de datos"],
        "priority_controls": ["AEG-AUTH-002", "AEG-PRIV-003", "AEG-GOV-003", "AEG-MON-001"],
        "report_intro": "Evaluación defensiva para servicios financieros y fintech. No constituye homologación bancaria ni certificación regulatoria.",
        "extra_rules": ["sector_banking_segregation", "sector_banking_model_risk", "sector_banking_data_residency"],
    },
    "insurance": {
        "id": "insurance",
        "name": "AEGIS INSURANCE",
        "terminology": "Proceso asegurador asistido por IA",
        "focus": ["datos de siniestros", "explicabilidad", "sesgo", "supervisión humana"],
        "priority_controls": ["AEG-PRIV-001", "AEG-AGENT-003", "AEG-GOV-002"],
        "report_intro": "Evaluación defensiva para procesos aseguradores. No constituye certificación regulatoria.",
        "extra_rules": ["sector_insurance_explainability", "sector_insurance_claims_privacy"],
    },
    "industrial": {
        "id": "industrial",
        "name": "AEGIS INDUSTRIAL",
        "terminology": "Sistema de IA industrial / OT",
        "focus": ["segmentación OT", "límites de seguridad", "disponibilidad", "supervisión humana"],
        "priority_controls": ["AEG-AGENT-002", "AEG-ISO-001", "AEG-MON-002"],
        "report_intro": "Evaluación defensiva para entornos industriales y OT. No sustituye análisis de seguridad funcional ni certificación industrial.",
        "extra_rules": ["sector_industrial_ot_segmentation", "sector_industrial_safety_limits"],
    },
    "ai_development": {
        "id": "ai_development",
        "name": "AEGIS AI DEVELOPMENT",
        "terminology": "Plataforma de desarrollo y agentes de IA",
        "focus": ["cadena de suministro de modelos", "evaluación de prompts", "seguridad de agentes", "datos de entrenamiento"],
        "priority_controls": ["AEG-AGENT-001", "AEG-AGENT-003", "AEG-GOV-001"],
        "report_intro": "Evaluación defensiva para equipos de desarrollo de IA y plataformas multiagente.",
        "extra_rules": ["sector_ai_model_supply_chain", "sector_ai_red_team"],
    },
    "msp_partners": {
        "id": "msp_partners",
        "name": "AEGIS MSP & PARTNERS",
        "terminology": "Servicio gestionado de IA para clientes",
        "focus": ["aislamiento multinquilino", "responsabilidad compartida", "acceso de operadores", "marca blanca"],
        "priority_controls": ["AEG-ISO-001", "AEG-ISO-002", "AEG-AUTH-002"],
        "report_intro": "Evaluación defensiva para consultoras, integradores y MSP. No declara despliegue multiusuario en red sin validación específica.",
        "extra_rules": ["sector_msp_tenant_isolation", "sector_msp_shared_responsibility"],
    },
}


def get_sector_profile(profile_id: str | None) -> dict[str, Any]:
    return SECTOR_PROFILES.get(profile_id or "generic", SECTOR_PROFILES["generic"])


def list_sector_profiles() -> list[dict[str, Any]]:
    return list(SECTOR_PROFILES.values())

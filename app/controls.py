"""Control catalogue mapped to OWASP, MITRE ATLAS and NIST AI RMF."""

from __future__ import annotations


CONTROLS: dict[str, dict[str, str]] = {
    "AEG-AUTH-001": {
        "title": "Autenticación obligatoria en todos los endpoints",
        "owasp": "API1:2023 Broken Object Level Authorization",
        "atlas": "AML.T0050",
        "nist": "PR.AA-01",
    },
    "AEG-AUTH-002": {
        "title": "Autorización granular por rol y recurso",
        "owasp": "API1:2023 / API5:2023",
        "atlas": "AML.T0050",
        "nist": "PR.AA-05",
    },
    "AEG-PRIV-001": {
        "title": "Minimización y clasificación de datos personales",
        "owasp": "API8:2023 Security Misconfiguration",
        "atlas": "AML.T0024",
        "nist": "PR.DS-01",
    },
    "AEG-PRIV-002": {
        "title": "Enmascaramiento de datos sensibles en trazas",
        "owasp": "API8:2023 / API10:2023",
        "atlas": "AML.T0024",
        "nist": "PR.DS-01",
    },
    "AEG-PRIV-003": {
        "title": "Cifrado en reposo y en tránsito",
        "owasp": "API8:2023",
        "atlas": "AML.T0029",
        "nist": "PR.DS-01 / PR.DS-02",
    },
    "AEG-AGENT-001": {
        "title": "Lista blanca de herramientas accesibles por agentes",
        "owasp": "API6:2023 Unrestricted Access to Business Flows",
        "atlas": "AML.T0048",
        "nist": "PR.AC-01",
    },
    "AEG-AGENT-002": {
        "title": "Límites de gasto y de operaciones por agente",
        "owasp": "API4:2023 Resource Consumption",
        "atlas": "AML.T0049",
        "nist": "PR.PS-01",
    },
    "AEG-AGENT-003": {
        "title": "Aprobación humana para acciones destructivas",
        "owasp": "API3:2023 Broken Object Property Level Authorization",
        "atlas": "AML.T0051",
        "nist": "GV.OC-03",
    },
    "AEG-GOV-001": {
        "title": "Inventario actualizado de modelos, datos y herramientas",
        "owasp": "API8:2023",
        "atlas": "AML.T0013",
        "nist": "GV.INV-01",
    },
    "AEG-GOV-002": {
        "title": "Propietario responsable y ciclo de vida definido",
        "owasp": "API8:2023",
        "atlas": "AML.T0013",
        "nist": "GV.PO-01",
    },
    "AEG-GOV-003": {
        "title": "Registro de riesgos con revisión periódica",
        "owasp": "API8:2023",
        "atlas": "AML.T0013",
        "nist": "GV.RM-01",
    },
    "AEG-MON-001": {
        "title": "Trazas con correlación por solicitud",
        "owasp": "API9:2023 Improper Inventory Management",
        "atlas": "AML.T0043",
        "nist": "DE.AE-03",
    },
    "AEG-MON-002": {
        "title": "Detección de regresiones de seguridad",
        "owasp": "API9:2023",
        "atlas": "AML.T0043",
        "nist": "DE.CM-01",
    },
    "AEG-ISO-001": {
        "title": "Aislamiento lógico entre clientes",
        "owasp": "API1:2023",
        "atlas": "AML.T0047",
        "nist": "PR.IR-01",
    },
    "AEG-ISO-002": {
        "title": "Separación de almacenamiento por inquilino",
        "owasp": "API1:2023",
        "atlas": "AML.T0047",
        "nist": "PR.IR-01",
    },
    "AEG-EVID-001": {
        "title": "Evidencias con hash verificable",
        "owasp": "API9:2023",
        "atlas": "AML.T0043",
        "nist": "PR.DS-06",
    },
    "AEG-EVID-002": {
        "title": "Manifiesto de evidencias con detección de alteraciones",
        "owasp": "API9:2023",
        "atlas": "AML.T0043",
        "nist": "PR.DS-06",
    },
}


def control_ref(control_id: str) -> str:
    item = CONTROLS.get(control_id)
    if not item:
        return control_id
    return f"{control_id} · OWASP {item['owasp']} · MITRE ATLAS {item['atlas']} · NIST AI RMF {item['nist']}"

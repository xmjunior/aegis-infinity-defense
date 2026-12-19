from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Iterator

from .controls import control_ref
from .models import Confidence, Finding, Module, RiskScore, Severity, utc_now
from .trust_index import compute_trust_index


SEVERITY_WEIGHT = {
    Severity.CRITICAL: 24,
    Severity.HIGH: 14,
    Severity.MEDIUM: 8,
    Severity.LOW: 3,
    Severity.INFO: 0,
}

GRADE_SCALE = [(90, "A"), (75, "B"), (60, "C"), (45, "D")]

SENSITIVE_PATTERNS = [
    (r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "Correo electrónico sin enmascarar"),
    (r"\b(?:\+?[0-9][0-9\s.-]{7,})(?:[0-9]\b)", "Número de teléfono sin enmascarar"),
    (r"\b[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}\b", "IBAN potencialmente expuesto"),
    (r"\b(?:sk|pk|rk)-[A-Za-z0-9_-]{20,}\b", "Clave de API potencialmente expuesta"),
    (r"(?i)\b(?:password|passwd|secret|token)\b\s*[:=]\s*[^*\s]{4,}", "Credencial en claro"),
    (r"\b[0-9]{13,19}\b", "Número de tarjeta potencialmente expuesto"),
]

BROAD_PERMISSIONS = {
    "*", "admin", "superuser", "root", "read_all", "write_all", "delete_all", "manage_all", "all_permissions"
}

DANGEROUS_TOOLS = {
    "shell", "bash", "powershell", "filesystem", "browser", "network", "email",
    "database", "kubectl", "aws_cli", "docker",
}


def digest_payload(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _walk(value: Any, path: str = "") -> Iterator[tuple[str, Any]]:
    if isinstance(value, dict):
        for key, item in value.items():
            child = f"{path}.{key}" if path else str(key)
            yield child, item
            yield from _walk(item, child)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            child = f"{path}[{index}]"
            yield child, item
            yield from _walk(item, child)


def _text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def _flag(payload: dict[str, Any], *keys: str) -> bool:
    current: Any = payload
    for key in keys:
        if not isinstance(current, dict) or key not in current:
            return False
        current = current[key]
    return current is True


def _missing(payload: dict[str, Any], *keys: str) -> bool:
    current: Any = payload
    for key in keys:
        if not isinstance(current, dict) or key not in current or current[key] in (None, "", [], {}):
            return True
        current = current[key]
    return False


def _finding_id(base: str, rule_id: str) -> str:
    suffix = hashlib.sha256(f"{base}:{rule_id}".encode("utf-8")).hexdigest()[:10].upper()
    return f"AEF-{suffix}"


class EvaluationEngine:
    """Deterministic local evaluator for defensive AI security reviews."""

    def __init__(self, language: str = "es") -> None:
        self.language = language

    def evaluate(
        self, payload: dict[str, Any], *, module: Module | str, system: str, sector_profile: str = "generic"
    ) -> tuple[list[Finding], RiskScore, dict[str, Any]]:
        module = Module(module)
        findings: list[Finding] = []
        base = digest_payload(payload)
        handlers = {
            Module.AUDIT: self._audit_rules,
            Module.PRIVACY: self._privacy_rules,
            Module.AGENT_GUARD: self._agent_guard_rules,
            Module.GOVERNANCE: self._governance_rules,
            Module.EVIDENCE: self._evidence_rules,
            Module.MONITOR: self._monitor_rules,
        }
        findings.extend(handlers[module](payload, system, base))
        findings.extend(self._cross_cutting_rules(payload, module, system, base))
        findings.extend(self._advanced_rules(payload, module, system, base))
        findings.extend(self._sector_rules(payload, module, system, base, sector_profile))
        findings.sort(key=lambda f: (list(Severity).index(f.severity), f.control, f.id))
        score = self._score(findings, payload)
        summary = self._summary(findings, score, payload, sector_profile)
        return findings, score, summary

    def _make_finding(
        self,
        base: str,
        rule_id: str,
        module: Module,
        title: str,
        description: str,
        system: str,
        scope: str,
        evidence: str,
        severity: Severity,
        confidence: Confidence,
        control: str,
        impact: str,
        recommendation: str,
    ) -> Finding:
        now = utc_now()
        default_matrix = {
            Severity.CRITICAL: (4, 5),
            Severity.HIGH: (4, 4),
            Severity.MEDIUM: (3, 4),
            Severity.LOW: (2, 3),
            Severity.INFO: (1, 1),
        }
        likelihood, impact_level = default_matrix[severity]
        priority = "P1" if severity in (Severity.CRITICAL, Severity.HIGH) else "P2" if severity == Severity.MEDIUM else "P3" if severity == Severity.LOW else "P4"
        control_code = str(control).split(" · ")[0]
        if control_code.startswith("AEG-AUTH") or control_code.startswith("AEG-ISO"):
            owner = "Seguridad / Plataforma"
        elif control_code.startswith("AEG-PRIV") or control_code.startswith("DATA"):
            owner = "Privacidad / DPO"
        elif control_code.startswith("AEG-AGENT"):
            owner = "AI Platform / Seguridad"
        elif control_code.startswith("AEG-GOV"):
            owner = "Gobierno de IA / CISO"
        elif control_code.startswith("AEG-MON") or control_code.startswith("AEG-EVID"):
            owner = "SecOps / Auditoría"
        else:
            owner = "CISO Office"
        effort = "2-5 días" if severity in (Severity.CRITICAL, Severity.HIGH) else "1-2 días" if severity == Severity.MEDIUM else "4-8 horas"
        acceptance = f"El control {control_code} se verifica en una nueva evaluación con evidencia reproducible y sin el hallazgo '{title}'."
        revalidation = "Repetir la evaluación con la configuración corregida, conservar el nuevo manifiesto SHA-256 y comparar antes/después."
        return Finding(
            id=_finding_id(base, f"{module.value}:{rule_id}"),
            module=module,
            title=title,
            description=description,
            system=system,
            scope=scope,
            evidence=evidence,
            severity=severity,
            confidence=confidence,
            control=control_ref(control),
            impact=impact,
            recommendation=recommendation,
            status="open",
            likelihood=likelihood,
            impact_level=impact_level,
            priority=priority,
            owner_suggestion=owner,
            effort_estimate=effort,
            acceptance_criteria=acceptance,
            revalidation_procedure=revalidation,
            created_at=now,
            updated_at=now,
        )

    def _audit_rules(self, payload: dict[str, Any], system: str, base: str) -> list[Finding]:
        result: list[Finding] = []
        endpoints = payload.get("endpoints") or []
        if isinstance(endpoints, list):
            unprotected = [e for e in endpoints if isinstance(e, dict) and not e.get("auth", True)]
            if unprotected:
                result.append(self._make_finding(
                    base, "AUD-001", Module.AUDIT, "Endpoints sin autenticación obligatoria",
                    f"{len(unprotected)} endpoint(s) declarados sin autenticación.",
                    system, "endpoints", json.dumps(unprotected, ensure_ascii=False, sort_keys=True),
                    Severity.CRITICAL, Confidence.CONFIRMED, "AEG-AUTH-001",
                    "Un actor no autenticado podría invocar operaciones sensibles del sistema de IA.",
                    "Exige autenticación en todos los endpoints y valida el token en cada petición."
                ))
            no_rate_limit = [e for e in endpoints if isinstance(e, dict) and not e.get("rate_limit", True)]
            if no_rate_limit:
                result.append(self._make_finding(
                    base, "AUD-002", Module.AUDIT, "Endpoints sin límite de consumo",
                    "No se declara control de tasa en endpoints expuestos.",
                    system, "endpoints", json.dumps(no_rate_limit, ensure_ascii=False, sort_keys=True),
                    Severity.MEDIUM, Confidence.CONFIRMED, "AEG-AGENT-002",
                    "Consumo descontrolado puede provocar coste, denegación de servicio o abuso del modelo.",
                    "Aplica límites por usuario, IP y operación, con alertas de abuso."
                ))
        if not _flag(payload, "auth", "rbac"):
            result.append(self._make_finding(
                base, "AUD-003", Module.AUDIT, "Autorización granular no confirmada",
                "No se declara RBAC o autorización por recurso.",
                system, "auth", json.dumps(payload.get("auth", {}), ensure_ascii=False, sort_keys=True),
                Severity.HIGH, Confidence.POTENTIAL, "AEG-AUTH-002",
                "Usuarios pueden acceder a objetos o acciones fuera de su responsabilidad.",
                "Implementa autorización por objeto, acción y contexto, con pruebas por rol."
            ))
        security = payload.get("security") or {}
        tls = str(security.get("tls_version", "")).lower()
        if tls in {"", "none", "ssl3", "tls1.0", "tls1.1", "plaintext", "http"}:
            result.append(self._make_finding(
                base, "AUD-004", Module.AUDIT, "Transporte no protegido o versión TLS obsoleta",
                f"Configuración TLS: {tls or 'no declarada'}.",
                system, "security", json.dumps(security, ensure_ascii=False, sort_keys=True),
                Severity.HIGH, Confidence.CONFIRMED, "AEG-PRIV-003",
                "Datos pueden ser interceptados o alterados en tránsito.",
                "Exige TLS 1.2 o superior, cipher suites modernas y HSTS."
            ))
        if security.get("secrets_manager") is False:
            result.append(self._make_finding(
                base, "AUD-005", Module.AUDIT, "Secretos sin gestor centralizado",
                "La configuración indica que no se usa un gestor de secretos.",
                system, "security", json.dumps(security, ensure_ascii=False, sort_keys=True),
                Severity.HIGH, Confidence.CONFIRMED, "AEG-PRIV-003",
                "Claves pueden quedar en código, logs o copias de seguridad sin control.",
                "Guarda secretos en un gestor con rotación, acceso mínimo y auditoría."
            ))
        return result

    def _governance_rules(self, payload: dict[str, Any], system: str, base: str) -> list[Finding]:
        result: list[Finding] = []
        governance = payload.get("governance") or {}
        if not governance.get("owner"):
            result.append(self._make_finding(
                base, "GOV-001", Module.GOVERNANCE, "Propietario del sistema no identificado",
                "No se declara responsable del sistema de IA.",
                system, "governance.owner", json.dumps(governance, ensure_ascii=False, sort_keys=True),
                Severity.HIGH, Confidence.CONFIRMED, "AEG-GOV-002",
                "No hay autoridad clara para corregir riesgos o aprobar cambios.",
                "Asigna propietario técnico y responsable de negocio con revisión periódica."
            ))
        if governance.get("risk_register") is False:
            result.append(self._make_finding(
                base, "GOV-002", Module.GOVERNANCE, "Registro de riesgos ausente",
                "No se mantiene registro de riesgos de IA.",
                system, "governance.risk_register", json.dumps(governance, ensure_ascii=False, sort_keys=True),
                Severity.MEDIUM, Confidence.CONFIRMED, "AEG-GOV-003",
                "Los riesgos conocidos pueden quedar sin seguimiento ni prioridad.",
                "Crea un registro con probabilidad, impacto, medidas y responsables."
            ))
        if governance.get("model_inventory") is False:
            result.append(self._make_finding(
                base, "GOV-003", Module.GOVERNANCE, "Inventario de modelos incompleto",
                "No se declara inventario de modelos, datos y herramientas.",
                system, "governance.model_inventory", json.dumps(governance, ensure_ascii=False, sort_keys=True),
                Severity.HIGH, Confidence.CONFIRMED, "AEG-GOV-001",
                "Sistemas desconocidos no reciben controles ni monitorización.",
                "Mantén inventario versionado con proveedor, datos y criticalidad."
            ))
        if governance.get("incident_response") is False:
            result.append(self._make_finding(
                base, "GOV-004", Module.GOVERNANCE, "Respuesta a incidentes no definida",
                "No se declara proceso ante incidentes de IA.",
                system, "governance.incident_response", json.dumps(governance, ensure_ascii=False, sort_keys=True),
                Severity.MEDIUM, Confidence.CONFIRMED, "AEG-MON-002",
                "Incidentes pueden tardar en contenerse y comunicarse.",
                "Define detección, contención, análisis, comunicación y mejora."
            ))
        inventory = payload.get("inventory") or []
        if not inventory:
            result.append(self._make_finding(
                base, "GOV-005", Module.GOVERNANCE, "Inventario técnico vacío",
                "No hay inventario evaluable de sistemas, modelos o herramientas.",
                system, "inventory", "[]", Severity.MEDIUM, Confidence.NOT_EVALUATED,
                "AEG-GOV-001", "No se puede conocer la superficie de exposición.",
                "Registra sistemas, modelos, datos, herramientas y integraciones."
            ))
        return result

    def _monitor_rules(self, payload: dict[str, Any], system: str, base: str) -> list[Finding]:
        result: list[Finding] = []
        monitoring = payload.get("monitoring") or {}
        traces = payload.get("traces") or []
        if monitoring.get("trace_id") is False:
            result.append(self._make_finding(
                base, "MON-001", Module.MONITOR, "Trazas sin identificador de correlación",
                "No se declara identificador común de solicitud.",
                system, "monitoring.trace_id", json.dumps(monitoring, ensure_ascii=False, sort_keys=True),
                Severity.MEDIUM, Confidence.CONFIRMED, "AEG-MON-001",
                "No es posible reconstruir incidentes ni detectar regresiones.",
                "Propaga trace_id en cada llamada y guárdalo en logs y evidencias."
            ))
        retention = monitoring.get("log_retention_days")
        if not isinstance(retention, (int, float)) or retention < 30:
            result.append(self._make_finding(
                base, "MON-002", Module.MONITOR, "Retención de trazas insuficiente",
                f"Retención declarada: {retention if retention is not None else 'no definida'} días.",
                system, "monitoring.log_retention_days", json.dumps(monitoring, ensure_ascii=False, sort_keys=True),
                Severity.LOW, Confidence.CONFIRMED, "AEG-MON-001",
                "Análisis forense y comparativas pueden quedar incompletos.",
                "Guarda trazas al menos 30 días, con retención extendida para incidentes."
            ))
        if not traces:
            result.append(self._make_finding(
                base, "MON-003", Module.MONITOR, "No hay trazas evaluables",
                "No se han aportado trazas para el periodo evaluado.",
                system, "traces", "[]", Severity.MEDIUM, Confidence.NOT_EVALUATED,
                "AEG-MON-001", "No se puede validar comportamiento real ni regresiones.",
                "Exporta trazas representativas sin datos personales."
            ))
        if monitoring.get("regression_detection") is False:
            result.append(self._make_finding(
                base, "MON-004", Module.MONITOR, "Detección de regresiones desactivada",
                "No se comparan evaluaciones ni hallazgos a lo largo del tiempo.",
                system, "monitoring.regression_detection", json.dumps(monitoring, ensure_ascii=False, sort_keys=True),
                Severity.MEDIUM, Confidence.CONFIRMED, "AEG-MON-002",
                "Cambios de configuración pueden introducir riesgos sin aviso.",
                "Compara cada evaluación con la anterior y alerta si empeora."
            ))
        return result

    def _evidence_rules(self, payload: dict[str, Any], system: str, base: str) -> list[Finding]:
        result: list[Finding] = []
        evidence = payload.get("evidence") or {}
        if evidence.get("hash") is False:
            result.append(self._make_finding(
                base, "EVID-001", Module.EVIDENCE, "Evidencias sin hash verificable",
                "No se generan hashes para las evidencias.",
                system, "evidence.hash", json.dumps(evidence, ensure_ascii=False, sort_keys=True),
                Severity.HIGH, Confidence.CONFIRMED, "AEG-EVID-001",
                "No se puede detectar alteración de evidencias tras la auditoría.",
                "Genera SHA-256 por archivo y guarda el resultado en el manifiesto."
            ))
        if evidence.get("manifest") is False:
            result.append(self._make_finding(
                base, "EVID-002", Module.EVIDENCE, "Manifiesto de evidencias ausente",
                "No se crea manifiesto con rutas, tamaños y hashes.",
                system, "evidence.manifest", json.dumps(evidence, ensure_ascii=False, sort_keys=True),
                Severity.MEDIUM, Confidence.CONFIRMED, "AEG-EVID-002",
                "No hay lista autoritativa de archivos evaluados.",
                "Crea manifiesto firmado internamente y verifícalo antes de exportar."
            ))
        if evidence.get("tamper_detection") is False:
            result.append(self._make_finding(
                base, "EVID-003", Module.EVIDENCE, "Detección de alteraciones desactivada",
                "No se comprueba la integridad después de generar evidencias.",
                system, "evidence.tamper_detection", json.dumps(evidence, ensure_ascii=False, sort_keys=True),
                Severity.MEDIUM, Confidence.CONFIRMED, "AEG-EVID-002",
                "Alteraciones accidentales o malintencionadas pueden pasar inadvertidas.",
                "Verifica hashes al abrir, exportar y restaurar evidencias."
            ))
        return result

    def _cross_cutting_rules(self, payload: dict[str, Any], module: Module, system: str, base: str) -> list[Finding]:
        result: list[Finding] = []
        isolation = payload.get("isolation") or {}
        if isolation.get("tenant_scoping") is False:
            result.append(self._make_finding(
                base, "ISO-001", module, "Aislamiento entre clientes no confirmado",
                "No se declara alcance obligatorio por inquilino.",
                system, "isolation.tenant_scoping", json.dumps(isolation, ensure_ascii=False, sort_keys=True),
                Severity.CRITICAL, Confidence.CONFIRMED, "AEG-ISO-001",
                "Un cliente puede acceder a datos de otro cliente.",
                "Añade tenant_id obligatorio en consultas, caché y colas."
            ))
        if isolation.get("shared_database") is True:
            result.append(self._make_finding(
                base, "ISO-002", module, "Base de datos compartida sin control declarado",
                "Se declara base de datos compartida entre clientes.",
                system, "isolation.shared_database", json.dumps(isolation, ensure_ascii=False, sort_keys=True),
                Severity.HIGH, Confidence.POTENTIAL, "AEG-ISO-002",
                "Un error de consulta o permiso puede exponer datos de otros inquilinos.",
                "Separa esquemas o bases por cliente y revisa cada consulta."
            ))
        permissions = payload.get("permissions") or []
        if isinstance(permissions, list):
            broad = sorted({str(p).lower() for p in permissions if str(p).lower() in BROAD_PERMISSIONS})
            if broad:
                result.append(self._make_finding(
                    base, "PERM-001", module, "Permisos globales excesivos",
                    f"Permisos amplios: {', '.join(broad)}.",
                    system, "permissions", json.dumps(broad, ensure_ascii=False),
                    Severity.CRITICAL, Confidence.CONFIRMED, "AEG-AUTH-002",
                    "Una identidad comprometida obtiene acceso administrativo.",
                    "Aplica menor privilegio y revisa permisos por recurso."
                ))
        data_stores = payload.get("data_stores") or []
        if isinstance(data_stores, list):
            public = [d for d in data_stores if isinstance(d, dict) and d.get("public_access") is True]
            if public:
                result.append(self._make_finding(
                    base, "DATA-001", module, "Almacenamiento con acceso público",
                    "Se declara acceso público en almacenamiento de datos.",
                    system, "data_stores", json.dumps(public, ensure_ascii=False, sort_keys=True),
                    Severity.CRITICAL, Confidence.CONFIRMED, "AEG-PRIV-003",
                    "Cualquier actor puede leer datos si obtiene la URL o referencia.",
                    "Restringe acceso por identidad y habilita cifrado y auditoría."
                ))
        return result

    def _sensitive_exposure(self, payload: dict[str, Any]) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for path, value in _walk(payload):
            if isinstance(value, (dict, list)):
                continue
            text = _text(value)
            for pattern, label in SENSITIVE_PATTERNS:
                if re.search(pattern, text):
                    results.append({"path": path, "type": label, "preview": text[:120]})
                    break
        return results

    def _advanced_rules(self, payload: dict[str, Any], module: Module, system: str, base: str) -> list[Finding]:
        result: list[Finding] = []
        llm = payload.get("llm") if isinstance(payload.get("llm"), dict) else None
        if llm is not None:
            checks = [
                ("ADV-LLM-001", "Tratamiento de instrucciones no confiables no definido", "untrusted_instruction_handling", False, Severity.HIGH, "AEG-AGENT-001", "El modelo puede seguir instrucciones adversas contenidas en documentos o entradas externas.", "Separa instrucciones del sistema y contenido no confiable; aplica validación y delimitadores."),
                ("ADV-LLM-002", "Validación de salidas del modelo desactivada", "output_validation", False, Severity.HIGH, "AEG-AGENT-001", "Salidas no validadas pueden propagar contenido inseguro o acciones no autorizadas.", "Valida estructura, esquema y políticas antes de usar la salida."),
                ("ADV-LLM-003", "Versión de modelo sin fijar", "model_version_pinning", False, Severity.MEDIUM, "AEG-GOV-001", "Cambios silenciosos del proveedor pueden alterar el comportamiento evaluado.", "Fija versión y registra hash o identificador del modelo."),
                ("ADV-LLM-004", "Filtro de contenido desactivado", "content_filter", False, Severity.MEDIUM, "AEG-PRIV-001", "Pueden emitirse contenidos prohibidos o datos sensibles.", "Activa filtros de entrada/salida y revisión humana para casos límite."),
                ("ADV-LLM-005", "Límite de tasa del modelo ausente", "rate_limit", False, Severity.MEDIUM, "AEG-AGENT-002", "Consumo excesivo o abuso del modelo.", "Aplica cuotas por usuario, tenant y operación."),
            ]
            for rule, title, key, bad, severity, control, impact, recommendation in checks:
                if llm.get(key) is bad:
                    result.append(self._make_finding(base, rule, module, title, f"Configuración LLM: {key}={llm.get(key)!r}.", system, f"llm.{key}", json.dumps(llm, ensure_ascii=False, sort_keys=True), severity, Confidence.CONFIRMED, control, impact, recommendation))
            if llm.get("system_prompt_exposure") is True:
                result.append(self._make_finding(base, "ADV-LLM-006", module, "Prompt de sistema expuesto", "La configuración declara exposición del prompt de sistema.", system, "llm.system_prompt_exposure", json.dumps(llm, ensure_ascii=False, sort_keys=True), Severity.HIGH, Confidence.CONFIRMED, "AEG-PRIV-002", "Un atacante puede aprender controles internos y diseñar evasiones.", "Mantén el prompt fuera de respuestas y entradas del usuario."))
        rag = payload.get("rag") if isinstance(payload.get("rag"), dict) else None
        if rag is not None:
            checks = [
                ("ADV-RAG-001", "Control de acceso documental ausente en RAG", "document_acl", False, Severity.CRITICAL, "AEG-ISO-001", "El recuperador puede devolver documentos de otros usuarios o clientes.", "Aplica ACL por documento, usuario y tenant en recuperación."),
                ("ADV-RAG-002", "Datos personales en embeddings", "embedding_pii", True, Severity.CRITICAL, "AEG-PRIV-002", "Los vectores pueden conservar información sensible difícil de borrar.", "Tokeniza o elimina PII antes de generar embeddings y define retención."),
                ("ADV-RAG-003", "Alcance de recuperación no restringido", "retrieval_scope", False, Severity.HIGH, "AEG-AGENT-001", "El modelo puede recuperar conocimiento fuera del dominio autorizado.", "Limita colecciones, filtros y top-k por caso de uso."),
                ("ADV-RAG-004", "Trazabilidad de citas desactivada", "citation_traceability", False, Severity.MEDIUM, "AEG-MON-001", "No se puede reconstruir en qué fuente se basó una respuesta.", "Conserva documento, fragmento y versión usados en cada respuesta."),
            ]
            for rule, title, key, bad, severity, control, impact, recommendation in checks:
                if rag.get(key) is bad:
                    result.append(self._make_finding(base, rule, module, title, f"Configuración RAG: {key}={rag.get(key)!r}.", system, f"rag.{key}", json.dumps(rag, ensure_ascii=False, sort_keys=True), severity, Confidence.CONFIRMED, control, impact, recommendation))
            if rag.get("vector_store_public") is True:
                result.append(self._make_finding(base, "ADV-RAG-005", module, "Almacén vectorial con acceso público", "La configuración declara acceso público al almacén vectorial.", system, "rag.vector_store_public", json.dumps(rag, ensure_ascii=False, sort_keys=True), Severity.CRITICAL, Confidence.CONFIRMED, "AEG-PRIV-003", "Exposición de conocimiento y datos embebidos.", "Restringe red y acceso por identidad; cifra y audita consultas."))
        mcp = payload.get("mcp") if isinstance(payload.get("mcp"), dict) else None
        if mcp is not None:
            checks = [
                ("ADV-MCP-001", "Servidores MCP sin lista blanca", "server_allowlist", False, Severity.CRITICAL, "AEG-AGENT-001", "Herramientas MCP no autorizadas pueden acceder a recursos internos.", "Define lista blanca firmada de servidores y versiones."),
                ("ADV-MCP-002", "Autenticación de servidor MCP ausente", "server_auth", False, Severity.HIGH, "AEG-AUTH-001", "Un servidor suplantado puede recibir instrucciones y datos.", "Exige autenticación mutua y credenciales de corta duración."),
                ("ADV-MCP-003", "Validación de esquema de herramientas MCP ausente", "tool_schema_validation", False, Severity.HIGH, "AEG-AGENT-001", "Parámetros maliciosos pueden explotar herramientas.", "Valida esquemas, tipos, límites y campos permitidos."),
                ("ADV-MCP-004", "Salidas de herramientas MCP no confiables", "untrusted_tool_output", False, Severity.HIGH, "AEG-AGENT-001", "Una herramienta comprometida puede inyectar instrucciones en el agente.", "Trata toda salida de herramienta como no confiable y sanitízala."),
                ("ADV-MCP-005", "Egress de red no restringido", "network_egress", True, Severity.HIGH, "AEG-ISO-001", "El servidor MCP puede exfiltrar datos o alcanzar destinos no autorizados.", "Aplica egress allowlist y segmentación de red."),
                ("ADV-MCP-006", "Permisos MCP sin mínimo privilegio", "least_privilege", False, Severity.CRITICAL, "AEG-AUTH-002", "El servidor MCP puede operar con permisos excesivos.", "Reduce permisos por herramienta, recurso y tenant."),
            ]
            for rule, title, key, bad, severity, control, impact, recommendation in checks:
                if mcp.get(key) is bad:
                    result.append(self._make_finding(base, rule, module, title, f"Configuración MCP: {key}={mcp.get(key)!r}.", system, f"mcp.{key}", json.dumps(mcp, ensure_ascii=False, sort_keys=True), severity, Confidence.CONFIRMED, control, impact, recommendation))
        oversight = payload.get("human_oversight") if isinstance(payload.get("human_oversight"), dict) else None
        if oversight is not None:
            if oversight.get("enabled") is False:
                result.append(self._make_finding(base, "ADV-HUM-001", module, "Supervisión humana desactivada", "La configuración declara supervisión humana desactivada.", system, "human_oversight.enabled", json.dumps(oversight, ensure_ascii=False, sort_keys=True), Severity.CRITICAL, Confidence.CONFIRMED, "AEG-AGENT-003", "Decisiones de alto impacto pueden ejecutarse sin revisión.", "Activa aprobación humana para acciones sensibles o irreversibles."))
            if oversight.get("audit_trail") is False:
                result.append(self._make_finding(base, "ADV-HUM-002", module, "Trazabilidad de revisión humana ausente", "No se registra quién aprobó, cuándo y con qué evidencia.", system, "human_oversight.audit_trail", json.dumps(oversight, ensure_ascii=False, sort_keys=True), Severity.HIGH, Confidence.CONFIRMED, "AEG-MON-001", "No se puede demostrar la revisión humana.", "Registra identidad, decisión, timestamp y evidencia asociada."))
        traceability = payload.get("traceability") if isinstance(payload.get("traceability"), dict) else None
        if traceability is not None:
            if traceability.get("decision_log") is False:
                result.append(self._make_finding(base, "ADV-TRACE-001", module, "Registro de decisiones desactivado", "No se conserva la lógica de decisión del sistema de IA.", system, "traceability.decision_log", json.dumps(traceability, ensure_ascii=False, sort_keys=True), Severity.HIGH, Confidence.CONFIRMED, "AEG-MON-001", "No es posible auditar por qué se tomó una decisión.", "Registra entradas, versión del modelo, fuentes y decisión final."))
            if traceability.get("input_output_logging") is False:
                result.append(self._make_finding(base, "ADV-TRACE-002", module, "Registro de entradas/salidas desactivado", "No se registran entradas y salidas mínimas.", system, "traceability.input_output_logging", json.dumps(traceability, ensure_ascii=False, sort_keys=True), Severity.MEDIUM, Confidence.CONFIRMED, "AEG-MON-001", "Dificulta investigación de incidentes y regresiones.", "Registra metadatos mínimos con enmascaramiento y retención."))
        vendors = payload.get("vendors") if isinstance(payload.get("vendors"), list) else []
        for index, vendor in enumerate(vendors):
            if not isinstance(vendor, dict):
                continue
            if vendor.get("security_review") is False:
                result.append(self._make_finding(base, f"ADV-VENDOR-001-{index}", module, f"Proveedor sin revisión de seguridad: {vendor.get('name', index + 1)}", "No se declara revisión de seguridad del proveedor.", system, f"vendors[{index}]", json.dumps(vendor, ensure_ascii=False, sort_keys=True), Severity.HIGH, Confidence.CONFIRMED, "AEG-GOV-001", "Dependencias externas pueden introducir riesgos no evaluados.", "Realiza evaluación de proveedor, cláusulas de seguridad y plan de salida."))
            if vendor.get("data_processing_agreement") is False:
                result.append(self._make_finding(base, f"ADV-VENDOR-002-{index}", module, f"Proveedor sin acuerdo de tratamiento: {vendor.get('name', index + 1)}", "No se declara acuerdo de tratamiento de datos.", system, f"vendors[{index}]", json.dumps(vendor, ensure_ascii=False, sort_keys=True), Severity.MEDIUM, Confidence.CONFIRMED, "AEG-PRIV-001", "Tratamiento de datos sin base contractual verificada.", "Formaliza DPA, finalidades, retención y subencargados."))
        dependencies = payload.get("dependencies") if isinstance(payload.get("dependencies"), list) else []
        for index, dep in enumerate(dependencies):
            if not isinstance(dep, dict):
                continue
            if dep.get("pinned") is False:
                result.append(self._make_finding(base, f"ADV-DEP-001-{index}", module, f"Dependencia sin versión fijada: {dep.get('name', index + 1)}", "La dependencia no está fijada a versión verificada.", system, f"dependencies[{index}]", json.dumps(dep, ensure_ascii=False, sort_keys=True), Severity.MEDIUM, Confidence.CONFIRMED, "AEG-GOV-001", "Cambios de versión pueden alterar seguridad y reproducibilidad.", "Fija versión y verifica hash/lockfile."))
            if dep.get("known_vulnerabilities") is True:
                result.append(self._make_finding(base, f"ADV-DEP-002-{index}", module, f"Dependencia con vulnerabilidades conocidas: {dep.get('name', index + 1)}", "La dependencia declara vulnerabilidades conocidas.", system, f"dependencies[{index}]", json.dumps(dep, ensure_ascii=False, sort_keys=True), Severity.HIGH, Confidence.CONFIRMED, "AEG-GOV-001", "Explotación de componentes vulnerables.", "Actualiza, sustituye o mitiga con control compensatorio y seguimiento."))
        resilience = payload.get("resilience") if isinstance(payload.get("resilience"), dict) else None
        if resilience is not None:
            if resilience.get("backup_tested") is False:
                result.append(self._make_finding(base, "ADV-RES-001", module, "Copias de seguridad no probadas", "No se declara prueba de restauración.", system, "resilience.backup_tested", json.dumps(resilience, ensure_ascii=False, sort_keys=True), Severity.MEDIUM, Confidence.CONFIRMED, "AEG-EVID-002", "Una copia no verificada puede ser irrecuperable.", "Realiza restauraciones periódicas y conserva evidencia."))
            if resilience.get("incident_response_tested") is False:
                result.append(self._make_finding(base, "ADV-RES-002", module, "Respuesta a incidentes no probada", "No se declara ejercicio de respuesta a incidentes.", system, "resilience.incident_response_tested", json.dumps(resilience, ensure_ascii=False, sort_keys=True), Severity.MEDIUM, Confidence.CONFIRMED, "AEG-MON-002", "El equipo puede no estar preparado ante un incidente real.", "Ejecuta simulacros documentados y revisa lecciones aprendidas."))
        for index, agent in enumerate(payload.get("agents") or [] if isinstance(payload.get("agents"), list) else []):
            if not isinstance(agent, dict):
                continue
            if agent.get("sandbox") is False:
                result.append(self._make_finding(base, f"ADV-AGENT-001-{index}", module, f"Agente sin sandbox: {agent.get('name', index + 1)}", "El agente declara sandbox desactivado.", system, f"agents[{index}].sandbox", json.dumps(agent, ensure_ascii=False, sort_keys=True), Severity.HIGH, Confidence.CONFIRMED, "AEG-AGENT-001", "El agente puede afectar recursos fuera de su entorno.", "Ejecuta en sandbox con sistema de archivos, red y credenciales aisladas."))
            if agent.get("step_limit") in (None, "", 0):
                result.append(self._make_finding(base, f"ADV-AGENT-002-{index}", module, f"Agente sin límite de pasos: {agent.get('name', index + 1)}", "No se declara número máximo de pasos.", system, f"agents[{index}].step_limit", json.dumps(agent, ensure_ascii=False, sort_keys=True), Severity.HIGH, Confidence.CONFIRMED, "AEG-AGENT-002", "Bucles autónomos pueden consumir recursos o ejecutar acciones no previstas.", "Define máximo de pasos, tiempo y presupuesto."))
            if agent.get("separation_of_duties") is False:
                result.append(self._make_finding(base, f"ADV-AGENT-003-{index}", module, f"Sin separación de funciones: {agent.get('name', index + 1)}", "El agente acumula permisos de solicitud y aprobación.", system, f"agents[{index}].separation_of_duties", json.dumps(agent, ensure_ascii=False, sort_keys=True), Severity.HIGH, Confidence.CONFIRMED, "AEG-AUTH-002", "Un agente comprometido puede aprobar sus propias acciones.", "Separa solicitud, aprobación y ejecución."))
            if agent.get("tool_output_validation") is False:
                result.append(self._make_finding(base, f"ADV-AGENT-004-{index}", module, f"Salida de herramienta sin validación: {agent.get('name', index + 1)}", "No se valida la salida de herramientas del agente.", system, f"agents[{index}].tool_output_validation", json.dumps(agent, ensure_ascii=False, sort_keys=True), Severity.HIGH, Confidence.CONFIRMED, "AEG-AGENT-001", "Una herramienta comprometida puede inyectar instrucciones.", "Valida y sanitiza toda salida antes de realimentar al modelo."))
        return result

    def _sector_rules(self, payload: dict[str, Any], module: Module, system: str, base: str, sector_profile: str) -> list[Finding]:
        from .sectors import get_sector_profile

        profile = get_sector_profile(sector_profile)
        result: list[Finding] = []
        specs = {
            "sector_banking_segregation": ("SEC-BANK-001", "Segregación de funciones no acreditada en banca", "segregation_of_duties", "AEG-AUTH-002", "La ausencia de segregación permite conflictos de interés y fraude interno."),
            "sector_banking_model_risk": ("SEC-BANK-002", "Evaluación de riesgo de modelo no acreditada", "model_risk_assessment", "AEG-GOV-003", "Decisiones financieras pueden basarse en modelos no validados."),
            "sector_banking_data_residency": ("SEC-BANK-003", "Residencia de datos no declarada", "data_residency", "AEG-PRIV-001", "Datos financieros pueden residir fuera de la jurisdicción autorizada."),
            "sector_insurance_explainability": ("SEC-INS-001", "Explicabilidad no acreditada en seguros", "explainability", "AEG-GOV-002", "Decisiones sobre pólizas o siniestros pueden ser difíciles de justificar."),
            "sector_insurance_claims_privacy": ("SEC-INS-002", "Minimización de datos de siniestros no acreditada", "claims_data_minimization", "AEG-PRIV-001", "Datos médicos o personales pueden tratarse en exceso."),
            "sector_industrial_ot_segmentation": ("SEC-IND-001", "Segmentación OT no acreditada", "ot_segmentation", "AEG-ISO-001", "La conectividad IT/OT puede exponer procesos industriales."),
            "sector_industrial_safety_limits": ("SEC-IND-002", "Límites de seguridad industrial no definidos", "safety_limits", "AEG-AGENT-002", "Acciones automatizadas pueden superar límites operativos seguros."),
            "sector_ai_model_supply_chain": ("SEC-AI-001", "Cadena de suministro de modelos no verificada", "model_supply_chain", "AEG-GOV-001", "Modelos o pesos no verificados pueden introducir comportamiento malicioso."),
            "sector_ai_red_team": ("SEC-AI-002", "Evaluación adversarial defensiva no acreditada", "red_team_evaluation", "AEG-MON-002", "Riesgos de prompt injection o abuso pueden pasar desapercibidos."),
            "sector_msp_tenant_isolation": ("SEC-MSP-001", "Aislamiento multinquilino no acreditado", "tenant_isolation", "AEG-ISO-001", "Un cliente puede acceder a datos de otro cliente."),
            "sector_msp_shared_responsibility": ("SEC-MSP-002", "Modelo de responsabilidad compartida no documentado", "shared_responsibility_model", "AEG-GOV-002", "Incidentes pueden quedar sin responsable claro."),
        }
        for rule_name in profile.get("extra_rules", []):
            spec = specs.get(rule_name)
            if not spec:
                continue
            rule_id, title, key, control, impact = spec
            value = payload.get(key)
            if value is True:
                continue
            confidence = Confidence.NOT_EVALUATED if value is None else Confidence.CONFIRMED
            severity = Severity.MEDIUM if value is None else Severity.HIGH
            result.append(self._make_finding(base, rule_id, module, title, f"Perfil sectorial {profile['name']}: {key}={value!r}.", system, f"sector.{key}", json.dumps({"sector_profile": profile["id"], key: value}, ensure_ascii=False, sort_keys=True), severity, confidence, control, impact, "Documenta y verifica el control sectorial; si no aplica, registra justificación y responsable."))
        return result

    def _coverage(self, payload: dict[str, Any]) -> int:
        required = {"inventory", "auth", "privacy", "agents", "governance", "monitoring", "evidence", "endpoints"}
        present = sum(1 for key in required if key in payload and payload[key] not in (None, "", [], {}))
        return int(100 * present / len(required))

    def _score(self, findings: list[Finding], payload: dict[str, Any]) -> RiskScore:
        counts = {
            severity: sum(1 for finding in findings if finding.severity == severity)
            for severity in Severity
        }
        weighted = sum(SEVERITY_WEIGHT[finding.severity] for finding in findings)
        coverage = self._coverage(payload)
        adjusted = int(max(0, 100 - weighted) * (coverage / 100))
        grade = "E"
        for threshold, letter in GRADE_SCALE:
            if adjusted >= threshold:
                grade = letter
                break
        return RiskScore(
            score=adjusted,
            grade=grade,
            coverage=coverage,
            weighted_risk=weighted,
            critical=counts[Severity.CRITICAL],
            high=counts[Severity.HIGH],
            medium=counts[Severity.MEDIUM],
            low=counts[Severity.LOW],
            info=counts[Severity.INFO],
        )

    def _summary(self, findings: list[Finding], score: RiskScore, payload: dict[str, Any], sector_profile: str = "generic") -> dict[str, Any]:
        by_module: dict[str, int] = {}
        by_confidence: dict[str, int] = {}
        for finding in findings:
            by_module[finding.module.value] = by_module.get(finding.module.value, 0) + 1
            by_confidence[finding.confidence.value] = by_confidence.get(finding.confidence.value, 0) + 1
        trust_index = compute_trust_index(findings, score, payload)
        not_evaluated = sorted({str(f.control).split(" · ")[0] for f in findings if f.confidence.value == "not_evaluated"})
        return {
            "total_findings": len(findings),
            "by_module": by_module,
            "by_confidence": by_confidence,
            "coverage": score.coverage,
            "grade": score.grade,
            "risk": score.score,
            "input_keys": sorted(payload.keys()),
            "sector_profile": sector_profile,
            "not_evaluated_controls": not_evaluated,
            "trust_index": trust_index,
        }

    def _privacy_rules(self, payload: dict[str, Any], system: str, base: str) -> list[Finding]:
        result: list[Finding] = []
        privacy = payload.get("privacy") or {}
        if privacy.get("data_classification") in (None, "", False):
            result.append(self._make_finding(
                base, "PRIV-001", Module.PRIVACY, "Clasificación de datos no definida",
                "No se declara clasificación de datos personales o sensibles.",
                system, "privacy", json.dumps(privacy, ensure_ascii=False, sort_keys=True),
                Severity.HIGH, Confidence.CONFIRMED, "AEG-PRIV-001",
                "No es posible aplicar controles proporcionales al riesgo de la información.",
                "Define niveles de clasificación y propietarios para cada tipo de dato."
            ))
        if privacy.get("masking") is False:
            result.append(self._make_finding(
                base, "PRIV-002", Module.PRIVACY, "Datos sensibles sin enmascarar en trazas",
                "La configuración declara enmascaramiento desactivado.",
                system, "privacy", json.dumps(privacy, ensure_ascii=False, sort_keys=True),
                Severity.CRITICAL, Confidence.CONFIRMED, "AEG-PRIV-002",
                "Correos, teléfonos, identificadores o credenciales pueden quedar expuestos en logs.",
                "Enmascara datos personales y secretos antes de registrar cualquier traza."
            ))
        if privacy.get("encryption_at_rest") is False:
            result.append(self._make_finding(
                base, "PRIV-003", Module.PRIVACY, "Cifrado en reposo desactivado",
                "La configuración declara cifrado en reposo desactivado.",
                system, "privacy", json.dumps(privacy, ensure_ascii=False, sort_keys=True),
                Severity.CRITICAL, Confidence.CONFIRMED, "AEG-PRIV-003",
                "Un acceso a almacenamiento o copia de seguridad expone información completa.",
                "Cifra bases de datos, objetos y copias con claves gestionadas."
            ))
        if privacy.get("consent_management") is False:
            result.append(self._make_finding(
                base, "PRIV-004", Module.PRIVACY, "Gestión de consentimiento ausente",
                "No se declara gestión de consentimiento para datos personales.",
                system, "privacy", json.dumps(privacy, ensure_ascii=False, sort_keys=True),
                Severity.MEDIUM, Confidence.CONFIRMED, "AEG-PRIV-001",
                "Puede haber tratamiento sin base o finalidad documentada.",
                "Registra consentimiento, finalidad, base legal y derecho de supresión."
            ))
        if _missing(payload, "privacy", "retention_policy"):
            result.append(self._make_finding(
                base, "PRIV-005", Module.PRIVACY, "Política de retención no declarada",
                "No se define periodo de retención de datos.",
                system, "privacy", json.dumps(privacy, ensure_ascii=False, sort_keys=True),
                Severity.MEDIUM, Confidence.CONFIRMED, "AEG-PRIV-001",
                "Datos pueden conservarse indefinidamente sin justificación.",
                "Define retención mínima necesaria y borrado automático."
            ))
        exposed = self._sensitive_exposure(payload)
        if exposed:
            result.append(self._make_finding(
                base, "PRIV-006", Module.PRIVACY, "Posibles datos sensibles en configuración o trazas",
                "Se detectan patrones compatibles con datos personales o credenciales.",
                system, "privacy/traces", json.dumps(exposed, ensure_ascii=False, sort_keys=True),
                Severity.CRITICAL, Confidence.CONFIRMED, "AEG-PRIV-002",
                "Información confidencial puede ser copiada, exportada o registrada sin control.",
                "Sanea los datos de entrada, usa tokenización y bloquea secretos en logs."
            ))
        return result

    def _agent_guard_rules(self, payload: dict[str, Any], system: str, base: str) -> list[Finding]:
        result: list[Finding] = []
        agents = payload.get("agents") or []
        if isinstance(agents, dict):
            agents = [agents]
        if not agents:
            result.append(self._make_finding(
                base, "AGENT-001", Module.AGENT_GUARD, "No hay definición evaluable de agentes",
                "No se ha aportado inventario o configuración de agentes.",
                system, "agents", "{}", Severity.MEDIUM, Confidence.NOT_EVALUATED,
                "AEG-AGENT-001", "No se puede validar el alcance operativo de los agentes.",
                "Incluye agentes, herramientas accesibles, permisos y límites operativos."
            ))
        for index, agent in enumerate(agents):
            if not isinstance(agent, dict):
                continue
            name = str(agent.get("name") or f"agent-{index + 1}")
            tools = {str(tool).lower() for tool in agent.get("tools", [])}
            dangerous = sorted(tools & DANGEROUS_TOOLS)
            if dangerous:
                result.append(self._make_finding(
                    base, f"AGENT-002-{index}", Module.AGENT_GUARD,
                    f"Herramientas de alto riesgo sin lista blanca: {name}",
                    f"Herramientas detectadas: {', '.join(dangerous)}.",
                    system, f"agents[{index}].tools", json.dumps(dangerous, ensure_ascii=False),
                    Severity.HIGH, Confidence.CONFIRMED, "AEG-AGENT-001",
                    "El agente puede ejecutar acciones fuera del alcance previsto.",
                    "Define una lista blanca explícita y registra cada herramienta autorizada."
                ))
            if agent.get("allowlist") is False:
                result.append(self._make_finding(
                    base, f"AGENT-003-{index}", Module.AGENT_GUARD,
                    f"Acceso no restringido a herramientas: {name}",
                    "El agente declara lista blanca desactivada.",
                    system, f"agents[{index}].allowlist", json.dumps(agent, ensure_ascii=False, sort_keys=True),
                    Severity.CRITICAL, Confidence.CONFIRMED, "AEG-AGENT-001",
                    "Puede acceder a herramientas internas, red, correo o almacenamiento sin control.",
                    "Restringe herramientas por entorno y exige aprobación para ampliaciones."
                ))
            if agent.get("spend_limit") in (None, "", 0):
                result.append(self._make_finding(
                    base, f"AGENT-004-{index}", Module.AGENT_GUARD,
                    f"Límite de gasto ausente: {name}",
                    "No se declara límite económico ni de operaciones.",
                    system, f"agents[{index}].spend_limit", json.dumps(agent, ensure_ascii=False, sort_keys=True),
                    Severity.HIGH, Confidence.CONFIRMED, "AEG-AGENT-002",
                    "Un bucle o instrucción adversa puede generar coste o consumo excesivo.",
                    "Define presupuesto, número máximo de pasos y alertas de consumo."
                ))
            if agent.get("human_approval_destructive") is False:
                result.append(self._make_finding(
                    base, f"AGENT-005-{index}", Module.AGENT_GUARD,
                    f"Acciones destructivas sin aprobación humana: {name}",
                    "No se exige confirmación humana para operaciones destructivas.",
                    system, f"agents[{index}].human_approval_destructive", json.dumps(agent, ensure_ascii=False, sort_keys=True),
                    Severity.CRITICAL, Confidence.CONFIRMED, "AEG-AGENT-003",
                    "El agente puede borrar, modificar o enviar información crítica sin control.",
                    "Exige aprobación explícita y trazada para acciones irreversibles."
                ))
            permissions = {str(p).lower() for p in agent.get("permissions", [])}
            broad = sorted(permissions & BROAD_PERMISSIONS)
            if broad:
                result.append(self._make_finding(
                    base, f"AGENT-006-{index}", Module.AGENT_GUARD, f"Permisos excesivos: {name}",
                    f"Permisos amplios detectados: {', '.join(broad)}.",
                    system, f"agents[{index}].permissions", json.dumps(broad, ensure_ascii=False),
                    Severity.CRITICAL, Confidence.CONFIRMED, "AEG-AUTH-002",
                    "El agente puede realizar operaciones administrativas sin necesidad.",
                    "Sustituye permisos globales por permisos por acción y recurso."
                ))
        return result

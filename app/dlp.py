"""DLP-GUARD local: ES/PT/EN detection, masking, anonymization and decisions."""

from __future__ import annotations

import hashlib
import re
from typing import Any

PATTERNS: dict[str, dict[str, Any]] = {
    "email": {"label": "Correo electrónico", "severity": "high", "regex": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")},
    "iban": {"label": "IBAN", "severity": "critical", "regex": re.compile(r"\b[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}\b")},
    "card": {"label": "Tarjeta bancaria", "severity": "critical", "regex": re.compile(r"\b(?:[0-9][ -]?){13,19}\b")},
    "api_key": {"label": "Clave API", "severity": "critical", "regex": re.compile(r"\b(?:sk|pk|rk|ghp|xoxb|AKIA)[A-Za-z0-9_\-]{12,}\b")},
    "secret": {"label": "Secreto o contraseña", "severity": "critical", "regex": re.compile(r"(?i)\b(?:password|passwd|contraseña|contrasena|clave(?:\s+api)?|secret(?:o)?|token|senha(?:\s+api)?)\b\s*[:=]\s*(?P<value>[^\s,;]{4,})")},
    "dni_nie": {"label": "DNI/NIE", "severity": "high", "regex": re.compile(r"\b(?:[0-9]{8}[A-Z]|[XYZ][0-9]{7}[A-Z])\b")},
    "tax_id": {"label": "Identificador fiscal", "severity": "high", "regex": re.compile(r"\b(?:ES)?[A-Z][0-9]{7}[A-Z0-9]\b")},
    "pt_tax_id": {"label": "NIF portugués", "severity": "high", "regex": re.compile(r"(?i)\b(?:NIF|NIPC)\b\s*[:=]?\s*(?P<value>[0-9]{9})\b")},
    "personal_name": {"label": "Nombre personal", "severity": "high", "regex": re.compile(r"(?i)\b(?:nombre|cliente|paciente|titular|contacto|nome|name|me\s+llamo|mi\s+nombre\s+es)\b\s*[:=]?\s*(?P<value>[A-ZÁÉÍÓÚÑ][a-záéíóúñ]+(?:\s+[A-ZÁÉÍÓÚÑ][a-záéíóúñ]+){1,3})")},
    "phone": {"label": "Teléfono", "severity": "high", "regex": re.compile(r"(?<!\d)(?:\+?[0-9][0-9\s.-]{7,}[0-9])(?!\d)")},
    "confidential": {"label": "Marcador confidencial", "severity": "high", "regex": re.compile(r"(?i)\b(confidencial|strictly confidential|confidential|interno restringido|secret project|projeto secreto|segredo comercial)\b")},
}

CUSTOM_PATTERN_CACHE: dict[str, re.Pattern[str]] = {}


def _custom_pattern(pattern: str) -> re.Pattern[str] | None:
    if pattern in CUSTOM_PATTERN_CACHE:
        return CUSTOM_PATTERN_CACHE[pattern]
    try:
        compiled = re.compile(pattern)
        CUSTOM_PATTERN_CACHE[pattern] = compiled
        return compiled
    except re.error:
        return None


def _mask_value(value: str, kind: str) -> str:
    if len(value) <= 4:
        return "***"
    if kind == "email":
        local, _, domain = value.partition("@")
        return f"{local[:1]}***@{domain}"
    if kind == "card":
        digits = re.sub(r"\D", "", value)
        return "**** **** **** " + digits[-4:]
    if kind == "iban":
        return value[:2] + "****" + value[-4:]
    if kind == "phone":
        return value[:2] + "****" + value[-2:]
    if kind in {"dni_nie", "tax_id", "pt_tax_id"}:
        return "***" + value[-3:]
    if kind == "personal_name":
        parts = value.split()
        return (parts[0][:1] + "*** " + parts[-1][:1] + "***") if len(parts) > 1 else value[:1] + "***"
    return value[:2] + "***" + value[-2:]


def scan_text(text: str, *, custom_patterns: list[str] | None = None) -> list[dict[str, Any]]:
    if not isinstance(text, str):
        text = str(text or "")
    findings: list[dict[str, Any]] = []
    for kind, spec in PATTERNS.items():
        for match in spec["regex"].finditer(text):
            groups = match.groupdict()
            value = groups.get("value") or match.group(0)
            start = match.start("value") if groups.get("value") is not None else match.start()
            end = match.end("value") if groups.get("value") is not None else match.end()
            findings.append({
                "kind": kind,
                "label": spec["label"],
                "severity": spec["severity"],
                "start": start,
                "end": end,
                "preview": _mask_value(value, kind),
                "sha256": hashlib.sha256(value.encode("utf-8")).hexdigest(),
            })
    for index, pattern in enumerate(custom_patterns or []):
        compiled = _custom_pattern(pattern)
        if not compiled:
            continue
        for match in compiled.finditer(text):
            value = match.group(0)
            findings.append({
                "kind": f"custom_{index + 1}",
                "label": "Patrón personalizado",
                "severity": "high",
                "start": match.start(),
                "end": match.end(),
                "preview": _mask_value(value, "secret"),
                "sha256": hashlib.sha256(value.encode("utf-8")).hexdigest(),
            })
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda item: (item["start"], severity_rank.get(item["severity"], 9), -(item["end"] - item["start"])))
    filtered: list[dict[str, Any]] = []
    last_end = -1
    for finding in findings:
        if finding["start"] < last_end:
            continue
        filtered.append(finding)
        last_end = finding["end"]
    return filtered


def mask_text(text: str, findings: list[dict[str, Any]] | None = None) -> str:
    findings = findings if findings is not None else scan_text(text)
    if not findings:
        return text
    parts: list[str] = []
    cursor = 0
    for finding in sorted(findings, key=lambda item: item["start"]):
        if finding["start"] < cursor:
            continue
        parts.append(text[cursor:finding["start"]])
        parts.append(_mask_value(text[finding["start"]:finding["end"]], finding["kind"]))
        cursor = finding["end"]
    parts.append(text[cursor:])
    return "".join(parts)


def anonymize_text(text: str, findings: list[dict[str, Any]] | None = None) -> str:
    findings = findings if findings is not None else scan_text(text)
    if not findings:
        return text
    parts: list[str] = []
    cursor = 0
    for index, finding in enumerate(sorted(findings, key=lambda item: item["start"]), start=1):
        if finding["start"] < cursor:
            continue
        parts.append(text[cursor:finding["start"]])
        parts.append(f"[{finding['kind'].upper()}_{index}]")
        cursor = finding["end"]
    parts.append(text[cursor:])
    return "".join(parts)


def decide(text: str, *, mode: str = "observe", block_enabled: bool = False, custom_patterns: list[str] | None = None) -> dict[str, Any]:
    findings = scan_text(text, custom_patterns=custom_patterns)
    severities = {finding["severity"] for finding in findings}
    if not findings:
        action = "allow"
    elif mode == "block" and block_enabled:
        action = "block"
    elif mode == "warn" or (mode == "block" and not block_enabled):
        action = "warn"
    else:
        action = "observe"
    return {
        "action": action,
        "mode": mode,
        "block_enabled": block_enabled,
        "findings": findings,
        "masked": mask_text(text, findings),
        "anonymized": anonymize_text(text, findings),
        "severity": "critical" if "critical" in severities else "high" if "high" in severities else "medium" if "medium" in severities else "none",
    }
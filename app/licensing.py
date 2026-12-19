"""Offline verifiable commercial licensing and deployment architecture metadata.

Token format: AEGIS2.<base64url(payload_json)>.<base64url(hmac_sha256)>
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import HTTPException

from . import config
from .db import connect, transaction, log_action
from .models import utc_now

TOKEN_PREFIX = "AEGIS2"

# Default offline signing secret for local verification.
# Production deployments can override via AEGIS_LICENSE_SECRET env var.
_DEFAULT_SECRET = None

TIER_CATALOG: dict[str, dict[str, Any]] = {
    "professional": {
        "edition": "professional",
        "display_name": "Professional",
        "tagline": "Auditoría defensiva IA para equipos individuales y pymes",
        "max_clients": 1,
        "max_projects": 3,
        "max_users": 5,
        "modules": ["audit", "privacy", "governance", "evidence", "monitor", "dlp"],
        "report_formats": ["html", "json", "pdf", "sarif"],
        "features": {
            "white_label": False,
            "soc_center": False,
            "agent_guard_lab": False,
            "saas_ready": False,
            "multi_client": False,
            "xlsx_export": False,
        },
        "deployments": ["corporate_private"],
    },
    "business": {
        "edition": "business",
        "display_name": "Business",
        "tagline": "Defensa activa, SOC local y control de agentes para organizaciones",
        "max_clients": 10,
        "max_projects": 30,
        "max_users": 25,
        "modules": ["audit", "privacy", "agent_guard", "governance", "evidence", "monitor", "dlp", "soc"],
        "report_formats": ["html", "json", "pdf", "xlsx", "sarif"],
        "features": {
            "white_label": False,
            "soc_center": True,
            "agent_guard_lab": True,
            "saas_ready": False,
            "multi_client": True,
            "xlsx_export": True,
        },
        "deployments": ["corporate_private"],
    },
    "enterprise": {
        "edition": "enterprise",
        "display_name": "Enterprise",
        "tagline": "Plataforma completa multi-tenant, marca blanca y arquitectura SaaS",
        "max_clients": None,
        "max_projects": None,
        "max_users": None,
        "modules": ["audit", "privacy", "agent_guard", "governance", "evidence", "monitor", "dlp", "soc", "partners"],
        "report_formats": ["html", "json", "pdf", "xlsx", "sarif"],
        "features": {
            "white_label": True,
            "soc_center": True,
            "agent_guard_lab": True,
            "saas_ready": True,
            "multi_client": True,
            "xlsx_export": True,
        },
        "deployments": ["corporate_private", "saas_multitenant"],
    },
}


def _signing_secret() -> bytes:
    raw = os.environ.get("AEGIS_LICENSE_SECRET") or _DEFAULT_SECRET
    if not raw:
        raise RuntimeError("Set AEGIS_LICENSE_SECRET for license signing or verification")
    return raw.encode("utf-8")


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def _license_file() -> Path:
    return Path(os.environ.get("AEGIS_LICENSE_PATH", config.LICENSE_PATH))


def _parse_iso(ts: str) -> datetime:
    normalized = ts.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def issue_license_token(
    edition: str,
    organization: str,
    *,
    days: int = 365,
    expires_at: str | None = None,
    license_id: str | None = None,
    deployment: str | None = None,
    max_clients: int | None = None,
    max_projects: int | None = None,
    max_users: int | None = None,
    secret: str | None = None,
) -> str:
    edition_key = edition.strip().lower()
    if edition_key not in TIER_CATALOG:
        raise ValueError(f"EDICION_INVALIDA: {edition}")
    tier = TIER_CATALOG[edition_key]
    now = datetime.now(timezone.utc)
    exp = expires_at or (now + timedelta(days=days)).isoformat(timespec="seconds").replace("+00:00", "Z")
    dep = deployment or ("saas_multitenant" if edition_key == "enterprise" else "corporate_private")
    if dep not in tier["deployments"]:
        dep = tier["deployments"][0]
    payload: dict[str, Any] = {
        "lic_id": license_id or f"LIC-{edition_key[:3].upper()}-{now.strftime('%Y%m%d%H%M%S')}",
        "edition": edition_key,
        "org": organization.strip() or "Organización Autorizada",
        "issued_at": now.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "expires_at": exp,
        "deployment": dep,
        "max_clients": tier["max_clients"] if max_clients is None else max_clients,
        "max_projects": tier["max_projects"] if max_projects is None else max_projects,
        "max_users": tier["max_users"] if max_users is None else max_users,
        "schema": "aegis-license/2",
    }
    encoded_payload = _b64url_encode(json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    key = secret.encode("utf-8") if secret else _signing_secret()
    sig = hmac.new(key, f"{TOKEN_PREFIX}.{encoded_payload}".encode("ascii"), hashlib.sha256).digest()
    return f"{TOKEN_PREFIX}.{encoded_payload}.{_b64url_encode(sig)}"


def verify_license_token(token: str, *, secret: str | None = None) -> dict[str, Any]:
    raw = (token or "").strip()
    parts = raw.split(".")
    if len(parts) != 3 or parts[0] != TOKEN_PREFIX:
        return {"valid": False, "error": "LICENSE_INVALID", "message": "Formato de licencia no válido."}
    prefix, encoded_payload, encoded_sig = parts
    key = secret.encode("utf-8") if secret else _signing_secret()
    expected_sig = hmac.new(key, f"{prefix}.{encoded_payload}".encode("ascii"), hashlib.sha256).digest()
    try:
        actual_sig = _b64url_decode(encoded_sig)
    except Exception:
        return {"valid": False, "error": "LICENSE_INVALID", "message": "Firma de licencia corrupta."}
    if not hmac.compare_digest(expected_sig, actual_sig):
        return {"valid": False, "error": "LICENSE_INVALID", "message": "Firma criptográfica no coincide (posible alteración)."}
    try:
        payload = json.loads(_b64url_decode(encoded_payload).decode("utf-8"))
    except Exception:
        return {"valid": False, "error": "LICENSE_INVALID", "message": "Carga útil de licencia ilegible."}
    edition_key = str(payload.get("edition", "")).lower()
    if edition_key not in TIER_CATALOG:
        return {"valid": False, "error": "LICENSE_INVALID", "message": "Edición de licencia desconocida."}
    expires_raw = payload.get("expires_at")
    if not expires_raw:
        return {"valid": False, "error": "LICENSE_INVALID", "message": "Licencia sin fecha de expiración."}
    try:
        exp_dt = _parse_iso(str(expires_raw))
    except Exception:
        return {"valid": False, "error": "LICENSE_INVALID", "message": "Fecha de expiración inválida."}
    now = datetime.now(timezone.utc)
    if exp_dt <= now:
        return {
            "valid": False,
            "error": "LICENSE_EXPIRED",
            "message": f"La licencia expiró el {exp_dt.date().isoformat()}.",
            "payload": payload,
        }
    tier = TIER_CATALOG[edition_key]
    days_remaining = max(0, (exp_dt - now).days)
    return {
        "valid": True,
        "error": None,
        "license_id": payload.get("lic_id", "LIC-UNKNOWN"),
        "edition": edition_key,
        "display_name": tier["display_name"],
        "organization": payload.get("org", "Organización Autorizada"),
        "issued_at": payload.get("issued_at"),
        "expires_at": payload.get("expires_at"),
        "days_remaining": days_remaining,
        "deployment": payload.get("deployment", "corporate_private"),
        "limits": {
            "max_clients": payload.get("max_clients", tier["max_clients"]),
            "max_projects": payload.get("max_projects", tier["max_projects"]),
            "max_users": payload.get("max_users", tier["max_users"]),
        },
        "modules": list(tier["modules"]),
        "report_formats": list(tier["report_formats"]),
        "features": dict(tier["features"]),
        "mode": "licensed",
    }


def _read_configured_token() -> tuple[str | None, str]:
    env_token = os.environ.get("AEGIS_LICENSE_KEY", "").strip()
    if env_token:
        return env_token, "env"
    lic_path = _license_file()
    if lic_path.is_file():
        content = lic_path.read_text(encoding="utf-8").strip()
        if content:
            return content, "file"
    return None, "none"


def _current_usage() -> dict[str, int]:
    try:
        with connect() as db:
            clients = db.execute("SELECT COUNT(*) AS n FROM clients WHERE active=1").fetchone()["n"]
            projects = db.execute("SELECT COUNT(*) AS n FROM projects WHERE active=1").fetchone()["n"]
            users = db.execute("SELECT COUNT(*) AS n FROM users WHERE active=1").fetchone()["n"]
        return {"clients": int(clients), "projects": int(projects), "users": int(users)}
    except Exception:
        return {"clients": 0, "projects": 0, "users": 0}


def get_active_license() -> dict[str, Any]:
    token, source = _read_configured_token()
    strict = os.environ.get("AEGIS_LICENSE_STRICT", "0") == "1"
    usage = _current_usage()
    if token:
        result = verify_license_token(token)
        result["source"] = source
        result["strict"] = strict
        result["usage"] = usage
        result["tiers"] = list(TIER_CATALOG.values())
        return result
    if strict:
        return {
            "valid": False,
            "error": "LICENSE_REQUIRED",
            "message": "Modo estricto activo: instale una licencia válida.",
            "edition": "unlicensed",
            "display_name": "Sin licencia",
            "organization": "-",
            "mode": "strict_unlicensed",
            "source": "none",
            "strict": True,
            "limits": {"max_clients": 0, "max_projects": 0, "max_users": 0},
            "modules": [],
            "report_formats": [],
            "features": {k: False for k in TIER_CATALOG["enterprise"]["features"]},
            "usage": usage,
            "tiers": list(TIER_CATALOG.values()),
        }
    tier = TIER_CATALOG["enterprise"]
    return {
        "valid": True,
        "error": None,
        "license_id": "EVAL-ENTERPRISE-LOCAL",
        "edition": "enterprise_evaluation",
        "display_name": "Enterprise (Evaluación local)",
        "organization": "Mario Belmonte Consulting Group · Evaluación",
        "issued_at": None,
        "expires_at": None,
        "days_remaining": None,
        "deployment": config.DEPLOYMENT_MODE,
        "limits": {"max_clients": None, "max_projects": None, "max_users": None},
        "modules": list(tier["modules"]),
        "report_formats": list(tier["report_formats"]),
        "features": dict(tier["features"]),
        "mode": "evaluation",
        "source": "default",
        "strict": False,
        "usage": usage,
        "tiers": list(TIER_CATALOG.values()),
    }


def activate_license(token: str, actor: str = "admin") -> dict[str, Any]:
    verified = verify_license_token(token)
    if not verified.get("valid"):
        code = 403 if verified.get("error") == "LICENSE_EXPIRED" else 422
        raise HTTPException(status_code=code, detail=f"{verified['error']}: {verified.get('message', '')}")
    lic_path = _license_file()
    lic_path.parent.mkdir(parents=True, exist_ok=True)
    lic_path.write_text(token.strip() + "\n", encoding="utf-8")
    with transaction() as db:
        log_action(
            db,
            actor,
            "activate",
            "license",
            {
                "license_id": verified["license_id"],
                "edition": verified["edition"],
                "organization": verified["organization"],
            },
        )
    return get_active_license()


def reset_license(actor: str = "admin") -> dict[str, Any]:
    lic_path = _license_file()
    if lic_path.is_file():
        lic_path.unlink()
    with transaction() as db:
        log_action(db, actor, "reset", "license", {"mode": "evaluation"})
    return get_active_license()


def enforce_feature(feature: str) -> None:
    lic = get_active_license()
    if not lic.get("valid"):
        raise HTTPException(status_code=403, detail=lic.get("error") or "LICENSE_INVALID")
    if lic.get("mode") == "evaluation":
        return
    features = lic.get("features") or {}
    if not features.get(feature, False):
        raise HTTPException(
            status_code=403,
            detail=f"LICENSE_FEATURE_RESTRICTED: la función '{feature}' no está incluida en la edición {lic.get('display_name', lic.get('edition'))}.",
        )


def enforce_quota(resource: str, current_count: int) -> None:
    lic = get_active_license()
    if not lic.get("valid"):
        raise HTTPException(status_code=403, detail=lic.get("error") or "LICENSE_INVALID")
    if lic.get("mode") == "evaluation":
        return
    limits = lic.get("limits") or {}
    key = f"max_{resource}"
    limit = limits.get(key)
    if limit is not None and current_count >= int(limit):
        raise HTTPException(
            status_code=403,
            detail=f"LICENSE_QUOTA_EXCEEDED: límite de {resource} ({limit}) alcanzado para la edición {lic.get('display_name', lic.get('edition'))}.",
        )


def deployment_architecture() -> dict[str, Any]:
    lic = get_active_license()
    mode = os.environ.get("AEGIS_DEPLOYMENT_MODE", config.DEPLOYMENT_MODE)
    if mode not in ("corporate_private", "saas_multitenant"):
        mode = "corporate_private"
    return {
        "schema": "aegis-deployment-architecture/1",
        "product": config.APP_TITLE,
        "version": config.APP_VERSION,
        "release": config.APP_RELEASE,
        "active_mode": mode,
        "bind_host": config.BIND_HOST,
        "is_frozen": config.IS_FROZEN,
        "data_dir": str(config.DATA_DIR),
        "storage_engine": "SQLite (local aislado)" if mode == "corporate_private" else "Adaptador relacional multi-tenant (listo para PostgreSQL)",
        "tenant_isolation": {
            "logical_scoping": True,
            "rbac_enforced": True,
            "cross_tenant_block": True,
            "per_client_emergency_stop": True,
            "audit_trail": True,
        },
        "supported_modes": [
            {
                "id": "corporate_private",
                "name": "Instalación Corporativa Privada",
                "status": "active" if mode == "corporate_private" else "available",
                "summary": "Despliegue on-premise / escritorio Windows x64 sin salida obligatoria a Internet, datos en %LOCALAPPDATA% o carpeta portable.",
                "requires_internet": False,
                "license_tiers": ["professional", "business", "enterprise"],
            },
            {
                "id": "saas_multitenant",
                "name": "Modalidad Web por Suscripción (SaaS Multi-Tenant)",
                "status": "active" if mode == "saas_multitenant" else "architecture_ready",
                "summary": "Arquitectura ASGI FastAPI reutilizable detrás de proxy TLS inverso con aislamiento lógico por cliente, RBAC, control de cuotas por plan y webhooks de facturación futuros.",
                "requires_internet": True,
                "license_tiers": ["enterprise"],
                "roadmap_components": [
                    "Reverse proxy HTTPS / TLS 1.3 + HSTS",
                    "Migración de almacén SQLite a PostgreSQL gestionado con RLS por tenant",
                    "OIDC / SSO corporativo (SAML2 / Entra ID / Google Workspace)",
                    "Pasarela de suscripciones Stripe / emisión automática de tokens AEGIS2",
                ],
            },
        ],
        "license_edition": lic.get("edition"),
        "license_valid": lic.get("valid"),
        "evaluated_at": utc_now(),
    }

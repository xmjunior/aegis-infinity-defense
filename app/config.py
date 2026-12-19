from __future__ import annotations

import os
import sys
from pathlib import Path

IS_FROZEN = bool(getattr(sys, "frozen", False))

if IS_FROZEN:
    BUNDLE_ROOT = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent)).resolve()
    APP_ROOT = Path(sys.executable).resolve().parent
else:
    BUNDLE_ROOT = Path(__file__).resolve().parents[1]
    APP_ROOT = BUNDLE_ROOT

ROOT = BUNDLE_ROOT


def _resolve_runtime_root() -> Path:
    explicit = os.environ.get("AEGIS_DATA_DIR")
    if explicit:
        return Path(explicit).expanduser().resolve()
    if IS_FROZEN:
        if (APP_ROOT / "portable.mode").is_file():
            return APP_ROOT / "runtime"
        local_app = os.environ.get("LOCALAPPDATA")
        base = Path(local_app) if local_app else Path.home()
        return base / "AEGIS-INFINITY-DEFENSE"
    return BUNDLE_ROOT


RUNTIME_ROOT = _resolve_runtime_root()
WEB_DIR = BUNDLE_ROOT / "web"
DATA_DIR = RUNTIME_ROOT / "data"
DB_PATH = Path(os.environ.get("AEGIS_DB_PATH", DATA_DIR / "aegis.db"))
REPORT_DIR = Path(os.environ.get("AEGIS_REPORT_DIR", RUNTIME_ROOT / "reports"))
EXPORT_DIR = Path(os.environ.get("AEGIS_EXPORT_DIR", RUNTIME_ROOT / "exports"))
EVIDENCE_DIR = Path(os.environ.get("AEGIS_EVIDENCE_DIR", RUNTIME_ROOT / "evidence"))
SCREENSHOT_DIR = Path(os.environ.get("AEGIS_SCREENSHOT_DIR", RUNTIME_ROOT / "screenshots"))
BACKUP_DIR = Path(os.environ.get("AEGIS_BACKUP_DIR", RUNTIME_ROOT / "backup"))
ARTIFACT_DIR = Path(os.environ.get("AEGIS_ARTIFACT_DIR", RUNTIME_ROOT / "artifacts"))
LICENSE_PATH = Path(os.environ.get("AEGIS_LICENSE_PATH", DATA_DIR / "license.key"))

for directory in (DATA_DIR, REPORT_DIR, EXPORT_DIR, EVIDENCE_DIR, SCREENSHOT_DIR, BACKUP_DIR, ARTIFACT_DIR):
    directory.mkdir(parents=True, exist_ok=True)

DEFAULT_PORT = 8848
PORT_CANDIDATES = (8848, 8849, 8850, 8851, 8852, 8853)
BIND_HOST = os.environ.get("AEGIS_HOST", "127.0.0.1")
DEPLOYMENT_MODE = os.environ.get("AEGIS_DEPLOYMENT_MODE", "corporate_private")
if DEPLOYMENT_MODE not in ("corporate_private", "saas_multitenant"):
    DEPLOYMENT_MODE = "corporate_private"

APP_TITLE = "AEGIS INFINITY DEFENSE ENTERPRISE"
APP_VERSION = "2.1.0"
APP_RELEASE = "2.1.0-commercial"
APP_VENDOR = "Mario Belmonte Consulting Group"
SUPPORTED_LANGUAGES = ("es", "pt", "en")

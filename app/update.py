"""Non-destructive local updater for AEGIS-TRACE AI Enterprise."""

from __future__ import annotations

import argparse
import json
import shutil
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from .config import BACKUP_DIR, ROOT


def update(package: Path) -> dict:
    if not package.is_file():
        raise FileNotFoundError(str(package))
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_root = BACKUP_DIR / f"pre_update_{stamp}"
    backup_root.mkdir(parents=True, exist_ok=True)
    for name in ("app", "web", "docs", "tests"):
        source = ROOT / name
        if source.is_dir():
            shutil.copytree(source, backup_root / name, dirs_exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="aegis_update_") as tmp:
        extracted = Path(tmp) / "package"
        with zipfile.ZipFile(package) as archive:
            archive.extractall(extracted)
        if not (extracted / "app" / "main.py").is_file():
            raise RuntimeError("Paquete inválido: falta app/main.py")
        for name in ("app", "web", "docs", "tests", "commercial"):
            source = extracted / name
            if source.is_dir():
                shutil.copytree(source, ROOT / name, dirs_exist_ok=True)
    return {"status": "UPDATED", "package": str(package), "backup": str(backup_root), "data_preserved": True}


def main() -> int:
    parser = argparse.ArgumentParser(description="Actualizador no destructivo AEGIS")
    parser.add_argument("--package", type=Path)
    args = parser.parse_args()
    package = args.package
    if package is None:
        candidates = sorted((ROOT / "updates").glob("*.zip")) if (ROOT / "updates").is_dir() else []
        if not candidates:
            print(json.dumps({"status": "NO_UPDATE_PACKAGE", "hint": "Coloque un ZIP en la carpeta updates/ o use --package"}, ensure_ascii=False))
            return 2
        package = candidates[-1]
    try:
        print(json.dumps(update(package), ensure_ascii=False))
        return 0
    except Exception as exc:
        print(json.dumps({"status": "UPDATE_FAILED", "error": str(exc)}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
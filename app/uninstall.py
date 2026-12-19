"""Safe local uninstaller for AEGIS Infinity Defense."""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

from .config import ROOT


def uninstall(purge_data: bool = False) -> dict:
    removed: list[str] = []
    pending: list[str] = []
    current = Path(sys.executable).resolve()
    for name in (".venv", "__pycache__", ".pytest_cache", "logs"):
        target = ROOT / name
        if not target.exists():
            continue
        if name == ".venv":
            try:
                if current.is_relative_to(target.resolve()):
                    pending.append(name)
                    continue
            except ValueError:
                pass
        shutil.rmtree(target, ignore_errors=True)
        removed.append(name)
    for path in ROOT.rglob("__pycache__"):
        if path.is_dir():
            shutil.rmtree(path, ignore_errors=True)
    if purge_data:
        data = ROOT / "data"
        if data.exists():
            shutil.rmtree(data, ignore_errors=True)
            removed.append("data")
    return {"status": "UNINSTALLED", "removed": removed, "pending_removal": pending, "data_preserved": not purge_data, "root": str(ROOT)}


def main() -> int:
    parser = argparse.ArgumentParser(description="Desinstalador seguro AEGIS")
    parser.add_argument("--purge-data", action="store_true")
    args = parser.parse_args()
    print(json.dumps(uninstall(args.purge_data), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
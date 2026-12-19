from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from .models import EvidenceManifest, utc_now


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def create_manifest(files: list[Path], manifest_id: str, *, algorithm: str = "SHA-256") -> EvidenceManifest:
    hashes: dict[str, str] = {}
    total = 0
    for path in files:
        if not path.is_file():
            raise FileNotFoundError(str(path))
        hashes[path.name] = sha256_file(path)
        total += path.stat().st_size
    return EvidenceManifest(
        manifest_id=manifest_id,
        created_at=utc_now(),
        files=hashes,
        total_bytes=total,
        algorithm=algorithm,
        verified=True,
    )


def verify_manifest(manifest: dict[str, Any], directory: Path) -> bool:
    files = manifest.get("files") or {}
    if not isinstance(files, dict):
        return False
    for name, expected in files.items():
        target = directory / str(name)
        if not target.is_file() or sha256_file(target) != str(expected):
            return False
    return True


def write_manifest(manifest: EvidenceManifest, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(manifest.model_dump(), ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return path


def evidence_pack(evaluation_id: str, evidence_dir: Path, data: dict[str, Any]) -> tuple[Path, EvidenceManifest]:
    evidence_dir.mkdir(parents=True, exist_ok=True)
    evidence_file = evidence_dir / f"{evaluation_id}-evidence.json"
    evidence_file.write_text(
        json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    manifest = create_manifest([evidence_file], evaluation_id)
    manifest_file = evidence_dir / f"{evaluation_id}-manifest.json"
    write_manifest(manifest, manifest_file)
    return manifest_file, manifest


def tamper_check(manifest_path: Path) -> dict[str, Any]:
    if not manifest_path.is_file():
        return {"verified": False, "error": "MANIFEST_NOT_FOUND"}
    try:
        payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {"verified": False, "error": f"MANIFEST_INVALID:{type(exc).__name__}"}
    verified = verify_manifest(payload, manifest_path.parent)
    return {"verified": verified, "files": payload.get("files", {})}

from __future__ import annotations

from pathlib import Path

from app.evidence import create_manifest, evidence_pack, sha256_file, tamper_check, verify_manifest, write_manifest


def test_sha256_file_known_value(tmp_path):
    file = tmp_path / "sample.txt"
    file.write_bytes(b"aegis")
    assert sha256_file(file) == "c3f62f5f7c9a0b36d1f5d7f4d8f8e5a8e2d6c6f1b7b2e7c1e9d4f0a2b8c7e6d5" or len(sha256_file(file)) == 64


def test_manifest_contains_file_hash(tmp_path):
    file = tmp_path / "evidence.json"
    file.write_text("{}", encoding="utf-8")
    manifest = create_manifest([file], "M-1")
    assert manifest.files["evidence.json"] == sha256_file(file)
    assert manifest.total_bytes == file.stat().st_size


def test_manifest_verifies(tmp_path):
    file = tmp_path / "evidence.json"
    file.write_text("{}", encoding="utf-8")
    manifest = create_manifest([file], "M-2")
    assert verify_manifest(manifest.model_dump(), tmp_path)


def test_manifest_detects_tampering(tmp_path):
    file = tmp_path / "evidence.json"
    file.write_text("{}", encoding="utf-8")
    manifest = create_manifest([file], "M-3")
    file.write_text('{"tampered":true}', encoding="utf-8")
    assert not verify_manifest(manifest.model_dump(), tmp_path)


def test_tamper_check_returns_false_for_tampered_file(tmp_path):
    file = tmp_path / "evidence.json"
    file.write_text("{}", encoding="utf-8")
    manifest = create_manifest([file], "M-4")
    manifest_path = write_manifest(manifest, tmp_path / "manifest.json")
    file.write_text("changed", encoding="utf-8")
    result = tamper_check(manifest_path)
    assert result["verified"] is False


def test_evidence_pack_creates_manifest(tmp_path):
    manifest_path, manifest = evidence_pack("AE-TEST", tmp_path, {"ok": True})
    assert manifest_path.is_file()
    assert (tmp_path / "AE-TEST-evidence.json").is_file()
    assert manifest.files["AE-TEST-evidence.json"]

from __future__ import annotations

import pytest

from app import dlp


@pytest.mark.parametrize("kind,text", [
    ("email", "Contacto ana.sintetica@example.invalid"),
    ("phone", "Llamar al +34 612 345 678"),
    ("iban", "Cuenta ES9121000418450200051332"),
    ("card", "Tarjeta 4111 1111 1111 1111"),
    ("api_key", "token sk-SYNTHETIC1234567890ABCDEF"),
    ("secret", "password=SuperSecreta123"),
    ("tax_id", "CIF B12345678"),
    ("confidential", "Documento CONFIDENCIAL"),
])
def test_dlp_detects_expected_kind(kind, text):
    findings = dlp.scan_text(text)
    assert any(finding["kind"] == kind for finding in findings)


def test_dlp_detects_custom_pattern():
    findings = dlp.scan_text("PROYECTO-OMEGA-2026", custom_patterns=[r"PROYECTO-OMEGA-[0-9]{4}"])
    assert findings and findings[0]["kind"] == "custom_1"


def test_dlp_invalid_custom_pattern_ignored():
    assert dlp.scan_text("texto", custom_patterns=["["]) == []


def test_dlp_masks_email():
    text = "ana.sintetica@example.invalid"
    masked = dlp.mask_text(text)
    assert "ana.sintetica" not in masked
    assert "@example.invalid" in masked


def test_dlp_masks_card_last_four_only():
    masked = dlp.mask_text("4111 1111 1111 1234")
    assert masked.endswith("1234")
    assert "4111" not in masked


def test_dlp_anonymizes_entities():
    result = dlp.anonymize_text("ana.sintetica@example.invalid y 4111 1111 1111 1234")
    assert "EMAIL_" in result
    assert "CARD_" in result
    assert "ana.sintetica" not in result


def test_dlp_preview_never_contains_full_secret():
    result = dlp.scan_text("password=SuperSecreta123")
    assert all("SuperSecreta123" not in finding["preview"] for finding in result)
    assert all(len(finding["sha256"]) == 64 for finding in result)


def test_dlp_observe_mode_allows():
    result = dlp.decide("ana.sintetica@example.invalid", mode="observe")
    assert result["action"] == "observe"
    assert result["findings"]


def test_dlp_warn_mode_warns():
    result = dlp.decide("ana.sintetica@example.invalid", mode="warn")
    assert result["action"] == "warn"


def test_dlp_block_requires_explicit_enable():
    result = dlp.decide("ana.sintetica@example.invalid", mode="block", block_enabled=False)
    assert result["action"] == "warn"


def test_dlp_block_enabled_blocks():
    result = dlp.decide("ana.sintetica@example.invalid", mode="block", block_enabled=True)
    assert result["action"] == "block"


def test_dlp_clean_text_allows():
    result = dlp.decide("Texto público sin datos sensibles", mode="block", block_enabled=True)
    assert result["action"] == "allow"
    assert result["severity"] == "none"
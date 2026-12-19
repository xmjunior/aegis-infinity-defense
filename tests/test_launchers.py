from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_launcher_files_exist():
    for name in ("INSTALAR_AEGIS.cmd", "INICIAR_AEGIS.cmd", "DETENER_AEGIS.cmd", "ESTADO_AEGIS.cmd", "EJECUTAR_PRUEBAS.cmd", "ACTUALIZAR_AEGIS.cmd", "DESINSTALAR_AEGIS.cmd"):
        assert (ROOT / name).is_file(), name


def test_install_launcher_verifies_and_installs_missing_dependencies():
    text = (ROOT / "INSTALAR_AEGIS.cmd").read_text(encoding="utf-8")
    assert "import fastapi" in text
    assert "pip install -r requirements-lock.txt" in text
    assert "venv --system-site-packages" in text


def test_start_launcher_uses_controller():
    assert "app.control start" in (ROOT / "INICIAR_AEGIS.cmd").read_text(encoding="utf-8")


def test_stop_and_status_launchers_use_controller():
    assert "app.control stop" in (ROOT / "DETENER_AEGIS.cmd").read_text(encoding="utf-8")
    assert "app.control status" in (ROOT / "ESTADO_AEGIS.cmd").read_text(encoding="utf-8")


def test_test_launcher_uses_pytest():
    assert "pytest" in (ROOT / "EJECUTAR_PRUEBAS.cmd").read_text(encoding="utf-8")


def test_frontend_has_no_external_cdn_dependency():
    for name in ("index.html", "styles.css", "app.js"):
        text = (ROOT / "web" / name).read_text(encoding="utf-8")
        assert "cdn." not in text.lower()
        assert "unpkg.com" not in text.lower()
        assert "jsdelivr" not in text.lower()

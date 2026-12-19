from __future__ import annotations

import json
import zipfile

from app.infinity_reports import generate_soc_report


def test_soc_report_creates_files(tmp_path):
    paths = generate_soc_report("es")
    assert all(paths[key] for key in ("json", "html", "pdf", "xlsx"))


def test_soc_pdf_header():
    paths = generate_soc_report("es")
    assert open(paths["pdf"], "rb").read().startswith(b"%PDF")


def test_soc_html_contains_title():
    paths = generate_soc_report("en")
    assert "AEGIS INFINITY DEFENSE" in open(paths["html"], encoding="utf-8").read()


def test_soc_xlsx_is_zip():
    paths = generate_soc_report("pt")
    assert zipfile.is_zipfile(paths["xlsx"])
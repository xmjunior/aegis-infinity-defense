from __future__ import annotations

import os
import tempfile
from pathlib import Path


_TEST_ROOT = Path(tempfile.mkdtemp(prefix="aegis_trace_tests_"))
os.environ["AEGIS_DB_PATH"] = str(_TEST_ROOT / "aegis_test.db")
os.environ["AEGIS_EVIDENCE_DIR"] = str(_TEST_ROOT / "evidence")
os.environ["AEGIS_REPORT_DIR"] = str(_TEST_ROOT / "reports")
os.environ["AEGIS_BACKUP_DIR"] = str(_TEST_ROOT / "backup")
os.environ["AEGIS_EXPORT_DIR"] = str(_TEST_ROOT / "exports")
os.environ["AEGIS_SCREENSHOT_DIR"] = str(_TEST_ROOT / "screenshots")
os.environ["AEGIS_ARTIFACT_DIR"] = str(_TEST_ROOT / "artifacts")
os.environ["AEGIS_AUTH_REQUIRED"] = "0"

os.environ["AEGIS_ADMIN_PASSWORD"] = "SyntheticTestAegis!2026"
os.environ["AEGIS_ANALYST_PASSWORD"] = "SyntheticTestAnalyst!2026"
os.environ["AEGIS_AUDITOR_PASSWORD"] = "SyntheticTestAuditor!2026"
os.environ["AEGIS_VIEWER_PASSWORD"] = "SyntheticTestViewer!2026"
os.environ["AEGIS_LICENSE_SECRET"] = "synthetic-test-only-signing-key"

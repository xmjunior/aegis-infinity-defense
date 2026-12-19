"""Real Windows E2E verification for compiled AEGIS INFINITY DEFENSE v2.1.0 release.

Verifies:
1. Silent non-admin install (/CURRENTUSER /VERYSILENT /DIR=...)
2. Real compiled binary startup with AEGIS_AUTH_REQUIRED=1
3. Authentication, RBAC, tenant isolation, path traversal protection
4. DLP Spanish detection/redaction/block & Agent Guard emergency stop + approval flow
5. Offline technical licensing control (tampered/expired/professional/business/enterprise)
6. Persistence across stop/restart on %LOCALAPPDATA% / AEGIS_DATA_DIR
7. Generation of all 5 audit report formats (PDF, HTML, XLSX, JSON, SARIF) & 4 SOC formats
8. Clean uninstall preserving user SQLite database
9. Portable ZIP self-contained runtime check (runtime/data/aegis.db)
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.licensing import issue_license_token  # noqa: E402

RELEASE_DIR = ROOT / "release"
SETUP_EXE = RELEASE_DIR / "AEGIS-INFINITY-DEFENSE-Enterprise-2.1.0-Setup.exe"
PORTABLE_ZIP = RELEASE_DIR / "AEGIS-INFINITY-DEFENSE-Enterprise-2.1.0-Portable-win64.zip"
RESULTS: list[dict[str, Any]] = []


def record(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append({"check": name, "passed": ok, "detail": detail})
    status = "PASS" if ok else "FAIL"
    print(f"[{status}] {name}" + (f" -> {detail}" if detail else ""), flush=True)
    if not ok:
        raise AssertionError(f"Check failed: {name} ({detail})")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def http_json(url: str, method: str = "GET", payload: dict | None = None, headers: dict | None = None) -> tuple[int, Any]:
    req_headers = {"Content-Type": "application/json", **(headers or {})}
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw)
        except Exception:
            body = raw
        return exc.code, body


def wait_health(base: str, proc: subprocess.Popen, timeout: int = 30) -> dict[str, Any]:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"Server exited prematurely with code {proc.returncode}")
        try:
            code, body = http_json(base + "/health")
            if code == 200 and isinstance(body, dict) and body.get("status") == "ok":
                return body
        except Exception:
            pass
        time.sleep(0.35)
    raise RuntimeError("Server health check timed out")


def stop_proc(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def start_binary(exe: Path, port: int, data_dir: Path | None, auth_required: bool = True) -> subprocess.Popen:
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    env["AEGIS_AUTH_REQUIRED"] = "1" if auth_required else "0"
    if data_dir is not None:
        env["AEGIS_DATA_DIR"] = str(data_dir)
    else:
        env.pop("AEGIS_DATA_DIR", None)
    return subprocess.Popen(
        [str(exe), "--port", str(port), "--no-browser"],
        cwd=str(exe.parent),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="aegis_win_verify_"))
    install_dir = work / "installed"
    data_dir = work / "user_data"
    portable_dir = work / "portable_run"
    print(f"VERIFY_WORKSPACE: {work}", flush=True)

    # 1. Silent non-admin install
    assert SETUP_EXE.is_file(), f"Missing {SETUP_EXE}"
    res = subprocess.run(
        [str(SETUP_EXE), "/CURRENTUSER", "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", f"/DIR={install_dir}"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
    )
    record("silent_non_admin_install", res.returncode == 0 and (install_dir / "AegisInfinityDefense.exe").is_file(), f"rc={res.returncode}")
    record("installer_files_present", (install_dir / "AegisInfinityCtl.exe").is_file() and (install_dir / "unins000.exe").is_file() and (install_dir / "Iniciar_AEGIS.cmd").is_file())

    # 2. Launch installed binary with auth enabled
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    proc = start_binary(install_dir / "AegisInfinityDefense.exe", port, data_dir, auth_required=True)
    try:
        health = wait_health(base, proc)
        record("installed_binary_health", health.get("release") == "2.1.0-commercial", json.dumps(health))

        # Auth required checks
        for ep in ("/api/clients", "/api/soc/summary", "/api/license", "/api/deployment/architecture"):
            code, _ = http_json(base + ep)
            record(f"unauth_blocked_{ep}", code == 401, f"status={code}")

        # Login as admin & viewer
        c, admin_login = http_json(base + "/api/auth/login", "POST", {"username": "admin", "password": "SyntheticTestAegis!2026"})
        record("admin_login", c == 200 and bool(admin_login.get("token")), f"status={c}")
        admin_hdr = {"X-AEGIS-Token": admin_login["token"]}

        c, viewer_login = http_json(base + "/api/auth/login", "POST", {"username": "viewer", "password": "SyntheticTestViewer!2026"})
        record("viewer_login", c == 200 and bool(viewer_login.get("token")), f"status={c}")
        viewer_hdr = {"X-AEGIS-Token": viewer_login["token"]}

        # RBAC check
        c, _ = http_json(base + "/api/license/activate", "POST", {"token": issue_license_token("business", "X", days=30)}, viewer_hdr)
        record("viewer_cannot_activate_license", c == 403, f"status={c}")

        # Path traversal block
        c, _ = http_json(base + "/api/restore", "POST", {"path": r"C:\Windows\win.ini"}, admin_hdr)
        record("restore_path_traversal_blocked", c == 403, f"status={c}")

        # DLP Spanish secret + DNI block & redaction
        c, dlp_res = http_json(
            base + "/api/dlp/scan",
            "POST",
            {"text": "DNI 12345678Z Contraseña: SuperSecreta987", "mode": "block", "block_enabled": True},
            admin_hdr,
        )
        record("dlp_block_and_redact", c == 200 and dlp_res["action"] == "block" and "SuperSecreta987" not in dlp_res["masked"] and "12345678Z" not in dlp_res["masked"], f"action={dlp_res.get('action')}")

        # Agent Guard emergency stop & resume
        c, _ = http_json(base + "/api/agent-guard/stop", "POST", {"client_id": "global", "scope": "*", "reason": "win-verify"}, admin_hdr)
        c2, denied = http_json(
            base + "/api/agent-guard/authorize", "POST",
            {"client_id": "CL-VERIFY", "agent_id": "a1", "tool": "filesystem_read", "operation": "read_file", "arguments": {"path": "public/a.txt"}},
            admin_hdr,
        )
        http_json(base + "/api/agent-guard/resume", "POST", {"client_id": "global", "scope": "*"}, admin_hdr)
        record("agent_guard_emergency_stop", c == 200 and c2 == 200 and denied.get("decision") == "deny", f"decision={denied.get('decision')}")

        # Offline license tier enforcement on compiled binary
        past = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat(timespec="seconds").replace("+00:00", "Z")
        c_bad, _ = http_json(base + "/api/license/activate", "POST", {"token": "AEGIS2.bad.sig"}, admin_hdr)
        c_exp, _ = http_json(base + "/api/license/activate", "POST", {"token": issue_license_token("enterprise", "Old", expires_at=past)}, admin_hdr)
        record("license_tampered_and_expired_rejected", c_bad == 422 and c_exp == 403, f"bad={c_bad}, exp={c_exp}")

        pro_tok = issue_license_token("professional", "Pro Verify", days=30)
        http_json(base + "/api/license/activate", "POST", {"token": pro_tok}, admin_hdr)
        c_pro_brand, _ = http_json(base + "/api/branding", "PUT", {"brand_name": "Nope"}, admin_hdr)
        c_pro_soc, _ = http_json(base + "/api/soc/correlate", "POST", {"client_id": "global", "window_minutes": 10}, admin_hdr)
        record("license_professional_enforced", c_pro_brand == 403 and c_pro_soc == 403, f"brand={c_pro_brand}, soc={c_pro_soc}")

        biz_tok = issue_license_token("business", "Biz Verify", days=30)
        http_json(base + "/api/license/activate", "POST", {"token": biz_tok}, admin_hdr)
        c_biz_soc, _ = http_json(base + "/api/soc/correlate", "POST", {"client_id": "CL-BIZ", "window_minutes": 10}, admin_hdr)
        c_biz_brand, _ = http_json(base + "/api/branding", "PUT", {"brand_name": "Nope"}, admin_hdr)
        record("license_business_enforced", c_biz_soc == 200 and c_biz_brand == 403, f"soc={c_biz_soc}, brand={c_biz_brand}")

        ent_tok = issue_license_token("enterprise", "Ent Verify", days=365, deployment="saas_multitenant")
        http_json(base + "/api/license/activate", "POST", {"token": ent_tok}, admin_hdr)
        c_ent_brand, _ = http_json(base + "/api/branding", "PUT", {"brand_name": "Mario Belmonte Consulting Group"}, admin_hdr)
        c_arch, arch = http_json(base + "/api/deployment/architecture", "GET", None, admin_hdr)
        record("license_enterprise_and_arch", c_ent_brand == 200 and c_arch == 200 and arch["tenant_isolation"]["cross_tenant_block"] is True, f"brand={c_ent_brand}")
        http_json(base + "/api/license/reset", "POST", {}, admin_hdr)

        # Create persistent client before restart
        persist_id = "CL-PERSIST-WIN"
        c_new, _ = http_json(
            base + "/api/clients", "POST",
            {"id": persist_id, "name": "PersistCorp Windows", "sector": "Tech", "country": "ES", "contact": "CISO", "data_residency": "UE"},
            admin_hdr,
        )
        record("create_persistent_client", c_new == 201, f"status={c_new}")

        # Generate audit (5 formats) and SOC (4 formats) reports from compiled binary
        _, evals = http_json(base + "/api/evaluations", "GET", None, admin_hdr)
        eval_id = evals[0]["id"]
        c_rep, rep = http_json(base + f"/api/reports/{eval_id}?language=es&audience=executive", "POST", {}, admin_hdr)
        files = rep.get("files", {}) if isinstance(rep, dict) else {}
        pdf_ok = Path(files.get("pdf", "")).read_bytes().startswith(b"%PDF") if files.get("pdf") else False
        xlsx_ok = zipfile.is_zipfile(files.get("xlsx", "")) if files.get("xlsx") else False
        record("audit_5_reports_from_exe", c_rep == 200 and set(files) == {"json", "html", "pdf", "xlsx", "sarif"} and pdf_ok and xlsx_ok, f"eval={eval_id}")

        c_soc, soc_rep = http_json(base + "/api/soc/report?language=es", "POST", {}, admin_hdr)
        sfiles = soc_rep.get("files", {}) if isinstance(soc_rep, dict) else {}
        spdf_ok = Path(sfiles.get("pdf", "")).read_bytes().startswith(b"%PDF") if sfiles.get("pdf") else False
        sxlsx_ok = zipfile.is_zipfile(sfiles.get("xlsx", "")) if sfiles.get("xlsx") else False
        record("soc_4_reports_from_exe", c_soc == 200 and set(sfiles) == {"json", "html", "pdf", "xlsx"} and spdf_ok and sxlsx_ok)
    finally:
        stop_proc(proc)

    # 3. Persistence across restart
    port2 = free_port()
    base2 = f"http://127.0.0.1:{port2}"
    proc2 = start_binary(install_dir / "AegisInfinityDefense.exe", port2, data_dir, auth_required=True)
    try:
        wait_health(base2, proc2)
        _, login2 = http_json(base2 + "/api/auth/login", "POST", {"username": "admin", "password": "SyntheticTestAegis!2026"})
        c_check, cl = http_json(base2 + "/api/clients/CL-PERSIST-WIN", "GET", None, {"X-AEGIS-Token": login2["token"]})
        record("persistence_after_restart", c_check == 200 and cl.get("name") == "PersistCorp Windows")
    finally:
        stop_proc(proc2)

    # 4. Clean uninstall preserving user data
    unins = install_dir / "unins000.exe"
    u_res = subprocess.run([str(unins), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"], check=False)
    time.sleep(2.5)
    record("uninstall_removes_exe_preserves_data", u_res.returncode == 0 and not (install_dir / "AegisInfinityDefense.exe").is_file() and (data_dir / "data" / "aegis.db").is_file(), f"rc={u_res.returncode}")

    # 5. Portable ZIP self-contained runtime check
    with zipfile.ZipFile(PORTABLE_ZIP, "r") as zf:
        zf.extractall(portable_dir)
    p_root = portable_dir / "AEGIS-INFINITY-DEFENSE-Portable"
    port3 = free_port()
    base3 = f"http://127.0.0.1:{port3}"
    proc3 = start_binary(p_root / "AegisInfinityDefense.exe", port3, None, auth_required=True)
    try:
        p_health = wait_health(base3, proc3)
        record("portable_zip_runs_and_creates_local_runtime_db", p_health.get("status") == "ok" and (p_root / "runtime" / "data" / "aegis.db").is_file())
    finally:
        stop_proc(proc3)

    # Save evidence JSON inside workspace evidence/
    out = ROOT / "evidence" / "VERIFICACION_WINDOWS_V2_1_0.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    summary = {
        "version": "2.1.0",
        "total_checks": len(RESULTS),
        "passed": sum(1 for r in RESULTS if r["passed"]),
        "failed": sum(1 for r in RESULTS if not r["passed"]),
        "checks": RESULTS,
        "workspace_used": str(work),
    }
    out.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"ALL_WINDOWS_CHECKS_PASSED: {summary['passed']}/{summary['total_checks']}", flush=True)
    print(f"EVIDENCE_WRITTEN: {out}", flush=True)
    # Clean temporary verification folders created by this script only
    shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

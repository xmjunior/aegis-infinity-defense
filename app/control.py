from __future__ import annotations

import argparse
import ctypes
import json
import os
import subprocess
import sys
import time
import urllib.request
import webbrowser
from pathlib import Path

from .config import APP_ROOT, BACKUP_DIR, DATA_DIR, DB_PATH, IS_FROZEN, ROOT

PID_FILE = DATA_DIR / "aegis.pid"
PORT_FILE = DATA_DIR / "aegis.port"


def pid_alive(pid: int) -> bool:
    if os.name == "nt":
        handle = ctypes.windll.kernel32.OpenProcess(0x1000, False, pid)
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            return bool(ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(code)) and code.value == 259)
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def read_pid() -> int | None:
    try:
        return int(PID_FILE.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None


def read_port() -> int | None:
    try:
        return int(PORT_FILE.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None


def health(port: int) -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2) as response:
            return response.status == 200
    except Exception:
        return False


def _server_command(port: int, demo: bool = False) -> tuple[list[str], str]:
    if IS_FROZEN:
        server_exe = APP_ROOT / "AegisInfinityDefense.exe"
        cmd = [str(server_exe), "--port", str(port), "--no-browser"]
        if demo:
            cmd.append("--demo")
        return cmd, str(APP_ROOT)
    cmd = [sys.executable, "-X", "utf8", "-m", "app.server", "--port", str(port), "--no-browser"]
    if demo:
        cmd.append("--demo")
    return cmd, str(ROOT)


def start(open_browser: bool = True, demo: bool = False) -> int:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    existing = read_pid()
    if existing and pid_alive(existing):
        port = read_port()
        url = f"http://127.0.0.1:{port}" + ("/?demo=1" if demo else "") if port else None
        print(json.dumps({"status": "ALREADY_RUNNING", "pid": existing, "url": url}, ensure_ascii=False))
        if open_browser and url:
            webbrowser.open(url)
        return 0
    for stale in (PID_FILE, PORT_FILE):
        stale.unlink(missing_ok=True)
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if os.name == "nt" else 0
    from .server import choose_port
    port = choose_port(None)
    cmd, cwd = _server_command(port, demo=demo)
    process = subprocess.Popen(
        cmd, cwd=cwd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=flags,
    )
    deadline = time.time() + 25
    while time.time() < deadline:
        if process.poll() is not None:
            print(json.dumps({"status": "START_FAILED", "exit_code": process.returncode}, ensure_ascii=False))
            return 1
        if health(port):
            break
        time.sleep(0.25)
    else:
        print(json.dumps({"status": "START_FAILED", "reason": "HEALTH_TIMEOUT"}, ensure_ascii=False))
        return 1
    PID_FILE.write_text(str(process.pid), encoding="utf-8")
    PORT_FILE.write_text(str(port), encoding="utf-8")
    url = f"http://127.0.0.1:{port}" + ("/?demo=1" if demo else "")
    print(json.dumps({"status": "STARTED", "pid": process.pid, "url": url}, ensure_ascii=False))
    if open_browser:
        webbrowser.open(url)
    return 0


def stop() -> int:
    pid = read_pid()
    if not pid or not pid_alive(pid):
        PID_FILE.unlink(missing_ok=True)
        PORT_FILE.unlink(missing_ok=True)
        print(json.dumps({"status": "NOT_RUNNING"}, ensure_ascii=False))
        return 0
    if os.name == "nt":
        result = subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True, text=True, check=False)
        if result.returncode == 0:
            PID_FILE.unlink(missing_ok=True)
            PORT_FILE.unlink(missing_ok=True)
            print(json.dumps({"status": "STOPPED", "pid": pid}, ensure_ascii=False))
            return 0
    try:
        os.kill(pid, 15)
        PID_FILE.unlink(missing_ok=True)
        PORT_FILE.unlink(missing_ok=True)
        print(json.dumps({"status": "STOPPED", "pid": pid}, ensure_ascii=False))
        return 0
    except OSError:
        print(json.dumps({"status": "STOP_FAILED", "pid": pid}, ensure_ascii=False))
        return 1


def status() -> int:
    pid = read_pid()
    port = read_port()
    alive = bool(pid and pid_alive(pid))
    result = {
        "status": "RUNNING" if alive else "STOPPED",
        "pid": pid if alive else None,
        "port": port if alive else None,
        "url": f"http://127.0.0.1:{port}" if alive and port else None,
        "health": health(port) if alive and port else False,
        "database": str(DB_PATH),
    }
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if alive else 3


def backup() -> int:
    from .db import backup_database
    from .models import utc_now
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    if not DB_PATH.is_file():
        print(json.dumps({"status": "NO_DATABASE", "database": str(DB_PATH)}, ensure_ascii=False))
        return 1
    target = BACKUP_DIR / f"aegis-backup-{utc_now().replace(':', '')}.db"
    backup_database(target)
    print(json.dumps({"status": "BACKUP_CREATED", "path": str(target), "filename": target.name}, ensure_ascii=False, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="AEGIS INFINITY DEFENSE ENTERPRISE controller")
    sub = parser.add_subparsers(dest="command", required=True)
    start_p = sub.add_parser("start")
    start_p.add_argument("--no-browser", action="store_true")
    start_p.add_argument("--demo", action="store_true")
    demo_p = sub.add_parser("demo")
    demo_p.add_argument("--no-browser", action="store_true")
    sub.add_parser("stop")
    sub.add_parser("status")
    sub.add_parser("backup")
    args = parser.parse_args()
    if args.command == "start":
        return start(open_browser=not args.no_browser, demo=args.demo)
    if args.command == "demo":
        return start(open_browser=not args.no_browser, demo=True)
    if args.command == "stop":
        return stop()
    if args.command == "backup":
        return backup()
    return status()


if __name__ == "__main__":
    raise SystemExit(main())

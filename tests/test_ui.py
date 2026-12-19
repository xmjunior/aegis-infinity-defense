from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
import urllib.request
import json
from pathlib import Path

import pytest
from playwright.sync_api import sync_playwright


ROOT = Path(__file__).resolve().parents[1]


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture(scope="module")
def live_server():
    port = free_port()
    env = dict(os.environ)
    env["AEGIS_AUTH_REQUIRED"] = "1"
    process = subprocess.Popen(
        [sys.executable, "-X", "utf8", "-m", "app.server", "--port", str(port), "--no-browser"],
        cwd=str(ROOT), env=env, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT,
    )
    base = f"http://127.0.0.1:{port}"
    deadline = time.time() + 45
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(base + "/health", timeout=2) as response:
                if response.status == 200:
                    break
        except Exception:
            time.sleep(0.25)
    else:
        process.terminate()
        raise RuntimeError("AEGIS test server did not start")
    yield base
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        yield browser
        browser.close()


def login_token(base):
    data = json.dumps({"username": "admin", "password": "SyntheticTestAegis!2026"}).encode("utf-8")
    request = urllib.request.Request(base + "/api/auth/login", data=data, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(request, timeout=5) as response:
        return json.loads(response.read())["token"]


def new_page(browser, base, viewport=None):
    token = login_token(base)
    page = browser.new_page(viewport=viewport or {"width": 1440, "height": 1000})
    page.add_init_script(f"localStorage.setItem('aegis-token', {json.dumps(token)});")
    errors = []
    page.on("console", lambda message: errors.append(message.text) if message.type == "error" else None)
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.goto(base, wait_until="networkidle", timeout=15000)
    return page, errors


def test_dashboard_loads_without_console_errors(browser, live_server):
    page, errors = new_page(browser, live_server)
    assert page.title() == "AEGIS INFINITY DEFENSE ENTERPRISE"
    assert page.locator("h1").first.inner_text() == "Panel ejecutivo"
    assert errors == []
    page.close()


def test_navigation_reaches_all_modules(browser, live_server):
    page, errors = new_page(browser, live_server)
    for view, heading in [("audit", "AEGIS Audit"), ("privacy", "AEGIS Privacy"), ("agent_guard", "AEGIS Agent Guard"), ("governance", "AEGIS Governance"), ("evidence", "AEGIS Evidence"), ("monitor", "AEGIS Monitor")]:
        page.locator(f'.nav-button[data-view="{view}"]').click()
        page.wait_for_timeout(350)
        assert page.locator("h1").first.inner_text() == heading
    assert errors == []
    page.close()


def test_language_switch_to_english(browser, live_server):
    page, _ = new_page(browser, live_server)
    page.locator('#language-switch button[data-lang="en"]').click()
    page.wait_for_timeout(500)
    assert page.locator("h1").first.inner_text() == "Executive dashboard"
    page.close()


def test_dark_theme_toggle(browser, live_server):
    page, _ = new_page(browser, live_server)
    page.locator("#theme-toggle").click()
    page.wait_for_timeout(300)
    assert page.locator("body").get_attribute("data-theme") == "dark"
    page.close()


def test_search_filters_clients(browser, live_server):
    page, _ = new_page(browser, live_server)
    page.locator('.nav-button[data-view="clients"]').click()
    page.wait_for_timeout(400)
    page.locator("#search").fill("NovaPay")
    page.wait_for_timeout(500)
    assert "NovaPay Fintech" in page.locator("main").inner_text()
    assert "Atlas Industrial Group" not in page.locator("main").inner_text()
    page.close()


def test_visual_wizard_and_advanced_json_open(browser, live_server):
    page, _ = new_page(browser, live_server)
    page.locator("#new-evaluation").click()
    page.wait_for_timeout(500)
    assert page.locator("#wizard-dialog").get_attribute("open") is not None
    assert page.locator("#wizard-project option").count() >= 1
    page.locator("#wizard-advanced").click()
    page.wait_for_timeout(300)
    assert page.locator("#evaluation-dialog").get_attribute("open") is not None
    page.locator("#evaluation-cancel").click()
    page.close()


def test_mobile_sidebar_toggle(browser, live_server):
    page, _ = new_page(browser, live_server, viewport={"width": 390, "height": 844})
    page.locator("#menu-toggle").click()
    page.wait_for_timeout(250)
    assert "sidebar-open" in (page.locator("body").get_attribute("class") or "")
    page.close()


def test_partners_and_trust_index_views(browser, live_server):
    page, errors = new_page(browser, live_server)
    page.locator('.nav-button[data-view="partners"]').click()
    page.wait_for_timeout(400)
    assert page.locator("h1").first.inner_text() == "Partners"
    assert "Marca blanca" in page.locator("main").inner_text()
    page.locator('.nav-button[data-view="agent_guard"]').click()
    page.wait_for_timeout(500)
    assert "AEGIS Trust Index" in page.locator("main").inner_text()
    assert errors == []
    page.close()


def test_infinity_defense_views_load(browser, live_server):
    page, errors = new_page(browser, live_server)
    for view, heading in [("soc", "Centro de operaciones"), ("policies", "Políticas"), ("dlp", "DLP-Guard"), ("lab", "Laboratorio Agent Guard"), ("incidents", "Incidentes")]:
        page.locator(f'.nav-button[data-view="{view}"]').click()
        page.wait_for_timeout(500)
        assert page.locator("h1").first.inner_text() == heading
    assert errors == []
    page.close()


def test_login_dialog_requires_authentication(browser, live_server):
    page = browser.new_page(viewport={"width": 1440, "height": 1000})
    page.goto(live_server, wait_until="networkidle", timeout=15000)
    assert page.locator("#login-dialog").get_attribute("open") is not None
    page.locator("#login-username").fill("admin")
    page.locator("#login-password").fill("SyntheticTestAegis!2026")
    page.locator("#login-form button[type=submit]").click()
    page.wait_for_timeout(900)
    assert page.locator("h1").first.inner_text() == "Panel ejecutivo"
    page.close()


def test_lab_tool_operation_and_argument_sync(browser, live_server):
    page, errors = new_page(browser, live_server)
    page.locator('.nav-button[data-view="lab"]').click()
    page.wait_for_timeout(600)
    page.locator("#lab-tool").select_option("email_send")
    page.wait_for_timeout(300)
    assert page.locator("#lab-operation").input_value() == "send_email"
    assert "Destinatario" in page.locator("#lab-arg-label").inner_text()
    page.locator("#lab-tool").select_option("filesystem_read")
    page.wait_for_timeout(300)
    assert page.locator("#lab-operation").input_value() == "read_file"
    assert errors == []
    page.close()

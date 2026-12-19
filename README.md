# AEGIS INFINITY DEFENSE ENTERPRISE — 2.1.0 evaluation source

Local AI risk assessment, DLP, agent safety evaluation, security monitoring and reporting. This is a sanitized evaluation copy of the commercial 2.1.0 source, not a production deployment. Commercial documentation, generated reports, screenshots, runtime data and original credentials/signing secret are excluded. Existing commercial installations must rotate their original default credentials and signing secret independently.

## Run locally

Python 3.11+ recommended. Install dependencies with `python -m pip install -r requirements.txt` (also install `httpx` for tests). Set a unique administrator password before starting with a fresh runtime directory. PowerShell example:

```powershell
$env:AEGIS_ADMIN_PASSWORD = Read-Host 'Choose a unique local password'
$env:AEGIS_DATA_DIR = "$env:TEMP\aegis-evaluation"
python -m app.server --no-browser
```

Open http://127.0.0.1:8848 and sign in as `admin` with your chosen password. Keep the service on loopback. Optional additional accounts use AEGIS_ANALYST_PASSWORD, AEGIS_AUDITOR_PASSWORD and AEGIS_VIEWER_PASSWORD. License signing/verification requires a separate locally configured AEGIS_LICENSE_SECRET; no commercial signing key is included. Default evaluation mode does not require a license token.

## Validation

`python -m pytest -q --ignore=tests/test_ui.py` — 243 tests passed in the preparation environment. Browser tests and Windows installer were not revalidated for this sanitized copy. Test-only credentials are synthetic. The application includes seeded demonstration data; these are not customer results.

## Buildathon provenance

This evaluation copy is derived from the existing AEGIS 2.1.0 commercial source. The precise pre-event versus event-period changes and Nexus usage must be documented from the original development records; this repository does not independently establish them.

Copyright Mario Belmonte Consulting Group. No general redistribution or commercial-use license is granted by this publication.

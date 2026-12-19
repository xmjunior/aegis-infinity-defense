from __future__ import annotations

import json

from .config import REPORT_DIR
from .db import connect
from .models import Finding
from .reports import generate_all


def generate_demo_reports() -> dict[str, dict[str, str]]:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    results: dict[str, dict[str, str]] = {}
    with connect() as db:
        projects = db.execute(
            "SELECT p.*,c.name AS client_name FROM projects p JOIN clients c ON c.id=p.client_id ORDER BY p.id"
        ).fetchall()
        for project in projects:
            evaluation = db.execute(
                "SELECT * FROM evaluations WHERE project_id=? ORDER BY performed_at DESC LIMIT 1",
                (project["id"],),
            ).fetchone()
            if not evaluation:
                continue
            client = db.execute("SELECT * FROM clients WHERE id=?", (project["client_id"],)).fetchone()
            findings = db.execute("SELECT * FROM findings WHERE evaluation_id=?", (evaluation["id"],)).fetchall()
            evaluation_dict = dict(evaluation)
            try:
                evaluation_dict["summary"] = json.loads(evaluation_dict.get("summary") or "{}")
            except (TypeError, ValueError):
                evaluation_dict["summary"] = {}
            finding_models = [Finding(**dict(row)) for row in findings]
            audience = {"CL-NOVAPAY-001": "ciso", "CL-ATLASIND-002": "risk", "CL-SYNTHIA-003": "cto"}.get(project["client_id"], "executive")
            for language in ("es", "pt", "en"):
                paths = generate_all(
                    evaluation_dict,
                    finding_models,
                    language=language,
                    client=dict(client),
                    project=dict(project),
                    output_dir=REPORT_DIR,
                    audience=audience,
                )
                results[f"{project['id']}_{language}_{audience}"] = {key: str(value) for key, value in paths.items()}
    (REPORT_DIR / "DEMO_REPORTS_MANIFEST.json").write_text(
        json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return results


if __name__ == "__main__":
    output = generate_demo_reports()
    print(json.dumps({"reports_generated": len(output), "manifest": str(REPORT_DIR / "DEMO_REPORTS_MANIFEST.json")}, ensure_ascii=False))

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from .config import DB_PATH


SCHEMA = """
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS clients (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  sector TEXT NOT NULL,
  country TEXT NOT NULL,
  contact TEXT NOT NULL,
  data_residency TEXT NOT NULL,
  created_at TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  notes TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS projects (
  id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL REFERENCES clients(id),
  name TEXT NOT NULL,
  scope TEXT NOT NULL,
  owner TEXT NOT NULL,
  environment TEXT NOT NULL,
  created_at TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  UNIQUE(client_id,name)
);
CREATE TABLE IF NOT EXISTS inventory (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id),
  system TEXT NOT NULL,
  version TEXT NOT NULL,
  model TEXT NOT NULL,
  provider TEXT NOT NULL,
  tools TEXT NOT NULL DEFAULT '[]',
  data_stores TEXT NOT NULL DEFAULT '[]',
  integrations TEXT NOT NULL DEFAULT '[]',
  owner TEXT NOT NULL,
  environment TEXT NOT NULL,
  criticality TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS evaluations (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id),
  system TEXT NOT NULL,
  module TEXT NOT NULL,
  performed_at TEXT NOT NULL,
  input_digest TEXT NOT NULL,
  score INTEGER NOT NULL,
  grade TEXT NOT NULL,
  coverage INTEGER NOT NULL,
  weighted_risk INTEGER NOT NULL,
  critical INTEGER NOT NULL,
  high INTEGER NOT NULL,
  medium INTEGER NOT NULL,
  low INTEGER NOT NULL,
  info INTEGER NOT NULL,
  summary TEXT NOT NULL,
  evidence_path TEXT NOT NULL,
  manifest_path TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  evaluation_id TEXT NOT NULL REFERENCES evaluations(id),
  module TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  system TEXT NOT NULL,
  scope TEXT NOT NULL,
  evidence TEXT NOT NULL,
  severity TEXT NOT NULL,
  confidence TEXT NOT NULL,
  control TEXT NOT NULL,
  impact TEXT NOT NULL,
  recommendation TEXT NOT NULL,
  status TEXT NOT NULL,
  likelihood INTEGER NOT NULL DEFAULT 3,
  impact_level INTEGER NOT NULL DEFAULT 3,
  priority TEXT NOT NULL DEFAULT 'P2',
  owner_suggestion TEXT NOT NULL DEFAULT 'CISO Office',
  effort_estimate TEXT NOT NULL DEFAULT '1-2 días',
  acceptance_criteria TEXT NOT NULL DEFAULT '',
  revalidation_procedure TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS comparisons (
  id TEXT PRIMARY KEY,
  baseline_id TEXT NOT NULL REFERENCES evaluations(id),
  current_id TEXT NOT NULL REFERENCES evaluations(id),
  delta_score INTEGER NOT NULL,
  regression INTEGER NOT NULL,
  severity_regression INTEGER NOT NULL,
  new_findings TEXT NOT NULL,
  resolved_findings TEXT NOT NULL,
  persistent_findings TEXT NOT NULL DEFAULT '[]',
  coverage_delta INTEGER NOT NULL DEFAULT 0,
  configuration_changed INTEGER NOT NULL DEFAULT 0,
  new_critical INTEGER NOT NULL DEFAULT 0,
  corrected_with_evidence INTEGER NOT NULL DEFAULT 0,
  performed_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS manifests (
  id TEXT PRIMARY KEY,
  evaluation_id TEXT NOT NULL REFERENCES evaluations(id),
  created_at TEXT NOT NULL,
  algorithm TEXT NOT NULL,
  files TEXT NOT NULL,
  total_bytes INTEGER NOT NULL,
  verified INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at TEXT NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  entity TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL,
  client_id TEXT,
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS defense_policies (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  client_id TEXT NOT NULL DEFAULT 'global',
  mode TEXT NOT NULL DEFAULT 'observe',
  block_enabled INTEGER NOT NULL DEFAULT 0,
  rules_json TEXT NOT NULL DEFAULT '{}',
  rate_limit_per_minute INTEGER NOT NULL DEFAULT 60,
  max_chars INTEGER NOT NULL DEFAULT 12000,
  human_approval_operations TEXT NOT NULL DEFAULT '[]',
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS defense_events (
  id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  policy_id TEXT,
  direction TEXT NOT NULL,
  request_id TEXT,
  action TEXT NOT NULL,
  mode TEXT NOT NULL,
  risk_score INTEGER NOT NULL DEFAULT 0,
  reasons_json TEXT NOT NULL DEFAULT '[]',
  detections_json TEXT NOT NULL DEFAULT '[]',
  redacted_excerpt TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS security_events (
  id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL DEFAULT 'global',
  source TEXT NOT NULL,
  severity TEXT NOT NULL,
  category TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  entity TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'new',
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS incidents (
  id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL DEFAULT 'global',
  title TEXT NOT NULL,
  severity TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  priority TEXT NOT NULL DEFAULT 'P2',
  summary TEXT NOT NULL,
  event_ids_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS incident_timeline (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id TEXT NOT NULL REFERENCES incidents(id),
  at TEXT NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  detail_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS agent_tools (
  id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL DEFAULT 'global',
  name TEXT NOT NULL,
  server TEXT NOT NULL,
  operations_json TEXT NOT NULL DEFAULT '[]',
  risk TEXT NOT NULL DEFAULT 'medium',
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS agent_actions (
  id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL DEFAULT 'global',
  agent_id TEXT NOT NULL,
  tool TEXT NOT NULL,
  operation TEXT NOT NULL,
  args_digest TEXT NOT NULL,
  decision TEXT NOT NULL,
  reason TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS agent_approvals (
  id TEXT PRIMARY KEY,
  action_id TEXT NOT NULL UNIQUE REFERENCES agent_actions(id),
  status TEXT NOT NULL DEFAULT 'pending',
  approver TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  decided_at TEXT
);
CREATE TABLE IF NOT EXISTS agent_executions (
  id TEXT PRIMARY KEY,
  action_id TEXT NOT NULL REFERENCES agent_actions(id),
  client_id TEXT NOT NULL,
  executed INTEGER NOT NULL,
  result TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS incident_events (
  incident_id TEXT NOT NULL REFERENCES incidents(id),
  event_id TEXT NOT NULL,
  PRIMARY KEY(incident_id,event_id)
);
CREATE TABLE IF NOT EXISTS emergency_stops (
  client_id TEXT NOT NULL,
  scope TEXT NOT NULL,
  reason TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  updated_at TEXT NOT NULL,
  PRIMARY KEY(client_id,scope)
);
CREATE TABLE IF NOT EXISTS rate_usage (
  client_id TEXT NOT NULL,
  window_start TEXT NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(client_id,window_start)
);
CREATE INDEX IF NOT EXISTS idx_projects_client ON projects(client_id);
CREATE INDEX IF NOT EXISTS idx_inventory_project ON inventory(project_id);
CREATE INDEX IF NOT EXISTS idx_evaluations_project ON evaluations(project_id);
CREATE INDEX IF NOT EXISTS idx_findings_evaluation ON findings(evaluation_id);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
CREATE INDEX IF NOT EXISTS idx_defense_events_client ON defense_events(client_id,created_at);
CREATE INDEX IF NOT EXISTS idx_security_events_client ON security_events(client_id,created_at);
CREATE INDEX IF NOT EXISTS idx_incidents_client ON incidents(client_id,created_at);
CREATE INDEX IF NOT EXISTS idx_agent_actions_client ON agent_actions(client_id,created_at);
"""


def connect(path: Path | str | None = None) -> sqlite3.Connection:
    target = Path(path) if path is not None else DB_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(target), timeout=20)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute("PRAGMA journal_mode=WAL")
    return connection


def init_db(path: Path | str | None = None) -> None:
    with connect(path) as db:
        db.executescript(SCHEMA)
        _migrate(db)


def _columns(db: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in db.execute(f"PRAGMA table_info({table})").fetchall()}


def _migrate(db: sqlite3.Connection) -> None:
    migrations = {
        "findings": {
            "likelihood": "INTEGER NOT NULL DEFAULT 3",
            "impact_level": "INTEGER NOT NULL DEFAULT 3",
            "priority": "TEXT NOT NULL DEFAULT 'P2'",
            "owner_suggestion": "TEXT NOT NULL DEFAULT 'CISO Office'",
            "effort_estimate": "TEXT NOT NULL DEFAULT '1-2 días'",
            "acceptance_criteria": "TEXT NOT NULL DEFAULT ''",
            "revalidation_procedure": "TEXT NOT NULL DEFAULT ''",
        },
        "comparisons": {
            "persistent_findings": "TEXT NOT NULL DEFAULT '[]'",
            "coverage_delta": "INTEGER NOT NULL DEFAULT 0",
            "configuration_changed": "INTEGER NOT NULL DEFAULT 0",
            "new_critical": "INTEGER NOT NULL DEFAULT 0",
            "corrected_with_evidence": "INTEGER NOT NULL DEFAULT 0",
        },
    }
    for table, columns in migrations.items():
        existing = _columns(db, table)
        for name, definition in columns.items():
            if name not in existing:
                db.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")
    db.commit()


@contextmanager
def transaction(path: Path | str | None = None) -> Iterator[sqlite3.Connection]:
    db = connect(path)
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def rows_to_dicts(rows: list[sqlite3.Row]) -> list[dict[str, Any]]:
    return [dict(row) for row in rows]


def json_load(value: Any, default: Any) -> Any:
    try:
        return json.loads(value) if isinstance(value, str) else value
    except (TypeError, ValueError):
        return default


def log_action(db: sqlite3.Connection, actor: str, action: str, entity: str, detail: dict[str, Any]) -> None:
    from .models import utc_now
    db.execute(
        "INSERT INTO audit_log(at,actor,action,entity,detail) VALUES(?,?,?,?,?)",
        (utc_now(), actor, action, entity, json.dumps(detail, ensure_ascii=False, sort_keys=True)),
    )


def database_status() -> dict[str, Any]:
    with connect() as db:
        counts: dict[str, int] = {}
        for table in ("clients", "projects", "inventory", "evaluations", "findings", "comparisons", "manifests"):
            counts[table] = int(db.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"])
        integrity = db.execute("PRAGMA integrity_check").fetchone()[0]
    return {"path": str(DB_PATH), "integrity": integrity, "counts": counts}


def backup_database(target: Path) -> Path:
    target.parent.mkdir(parents=True, exist_ok=True)
    with connect() as source:
        backup = sqlite3.connect(str(target))
        with backup:
            source.backup(backup)
        backup.close()
    return target


def restore_database(source: Path, target: Path) -> None:
    if not source.is_file():
        raise FileNotFoundError(str(source))
    with connect(source) as incoming:
        destination = sqlite3.connect(str(target))
        with destination:
            incoming.backup(destination)
        destination.close()

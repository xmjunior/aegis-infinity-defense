from __future__ import annotations

from app.config import DB_PATH
from app.db import backup_database, connect, database_status, init_db, restore_database, transaction
from app.models import utc_now


def test_database_status_integrity():
    status = database_status()
    assert status["integrity"] == "ok"
    assert status["counts"]["clients"] >= 3


def test_backup_and_restore_roundtrip(tmp_path):
    target = tmp_path / "backup.db"
    backup_database(target)
    assert target.is_file()
    restore_database(target, DB_PATH)
    assert database_status()["integrity"] == "ok"


def test_client_isolation_by_project():
    with connect() as db:
        rows = db.execute(
            "SELECT p.id AS project_id, p.client_id FROM projects p ORDER BY p.id"
        ).fetchall()
    assert len({row["client_id"] for row in rows}) >= 3
    for row in rows:
        assert row["project_id"].startswith("PR-")


def test_transaction_rolls_back_on_error():
    identifier = "CL-ROLLBACK-TEST"
    try:
        with transaction() as db:
            db.execute(
                "INSERT INTO clients(id,name,sector,country,contact,data_residency,created_at,active,notes) VALUES(?,?,?,?,?,?,?,?,?)",
                (identifier, identifier, "Test", "Test", "Test", "Test", utc_now(), 1, ""),
            )
            raise RuntimeError("force rollback")
    except RuntimeError:
        pass
    with connect() as db:
        assert db.execute("SELECT 1 FROM clients WHERE id=?", (identifier,)).fetchone() is None


def test_init_db_idempotent():
    init_db()
    init_db()
    assert database_status()["integrity"] == "ok"

import json
import sqlite3
from contextlib import closing

from .domain import Alert, Rollback


class Store:
    def __init__(self, path: str):
        self.path = path
        with closing(self.connect()) as db, db:
            db.executescript("""
                PRAGMA journal_mode = WAL;
                CREATE TABLE IF NOT EXISTS incident (
                    id TEXT PRIMARY KEY,
                    alert TEXT NOT NULL,
                    status TEXT NOT NULL,
                    detail TEXT NOT NULL DEFAULT '{}',
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS rollback_attempt (
                    uid TEXT NOT NULL,
                    revision INTEGER NOT NULL,
                    incident_id TEXT NOT NULL UNIQUE,
                    PRIMARY KEY (uid, revision)
                );
            """)

    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    def record(self, alert: Alert) -> bool:
        with closing(self.connect()) as db, db:
            cursor = db.execute(
                "INSERT OR IGNORE INTO incident (id, alert, status) VALUES (?, ?, 'received')",
                (alert.key, alert.model_dump_json()),
            )
            return cursor.rowcount == 1

    def claim_rollback(self, key: str, rollback: Rollback) -> bool:
        with closing(self.connect()) as db, db:
            cursor = db.execute(
                "INSERT OR IGNORE INTO rollback_attempt VALUES (?, ?, ?)",
                (rollback.uid, rollback.failed_revision, key),
            )
            return cursor.rowcount == 1

    def update(self, key: str, status: str, detail: dict):
        with closing(self.connect()) as db, db:
            db.execute(
                "UPDATE incident SET status=?, detail=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                (status, json.dumps(detail), key),
            )

    def get(self, key: str) -> dict | None:
        with closing(self.connect()) as db:
            row = db.execute("SELECT * FROM incident WHERE id=?", (key,)).fetchone()
        if row is None:
            return None
        incident = dict(row)
        for field in ("alert", "detail"):
            incident[field] = json.loads(incident[field])
        return incident

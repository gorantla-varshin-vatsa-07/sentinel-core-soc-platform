"""SQLite persistence with numbered migrations.

Design notes
- Every table carries org_id so organisations can be isolated later. Today one default org (id 1) exists.
- Migrations are append-only. Migration 1 is the v1.0 `incidents` table exactly as it shipped, so
  existing databases upgrade in place without losing incident history.
- PostgreSQL path: the SQL here is portable except INSERT OR IGNORE / AUTOINCREMENT; see docs/DEPLOYMENT.md.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from . import settings

MIGRATIONS: list[str] = [
    # 1 — v1.0 schema (unchanged)
    """CREATE TABLE IF NOT EXISTS incidents (
        id TEXT PRIMARY KEY, created_at TEXT NOT NULL, status TEXT, severity TEXT,
        type TEXT, attack_id TEXT, body TEXT NOT NULL)""",
    # 2 — platform tables + indexed incident columns
    """
    ALTER TABLE incidents ADD COLUMN org_id INTEGER NOT NULL DEFAULT 1;
    ALTER TABLE incidents ADD COLUMN category TEXT;
    ALTER TABLE incidents ADD COLUMN correlation_key TEXT;
    ALTER TABLE incidents ADD COLUMN risk_score INTEGER;
    ALTER TABLE incidents ADD COLUMN last_seen TEXT;
    ALTER TABLE incidents ADD COLUMN updated_at TEXT;
    CREATE INDEX IF NOT EXISTS ix_inc_org_key ON incidents(org_id, correlation_key, status);
    CREATE INDEX IF NOT EXISTS ix_inc_org_created ON incidents(org_id, created_at);

    CREATE TABLE IF NOT EXISTS orgs (id INTEGER PRIMARY KEY, name TEXT NOT NULL, created_at TEXT NOT NULL);
    INSERT OR IGNORE INTO orgs (id, name, created_at) VALUES (1, 'Default organisation', datetime('now'));

    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL DEFAULT 1,
        username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, role TEXT NOT NULL,
        display_name TEXT, active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL,
        last_login TEXT, failed_logins INTEGER NOT NULL DEFAULT 0, locked_until TEXT);

    CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, csrf_token TEXT NOT NULL,
        created_at TEXT NOT NULL, expires_at TEXT NOT NULL, ip TEXT);

    CREATE TABLE IF NOT EXISTS sources (
        id TEXT PRIMARY KEY, org_id INTEGER NOT NULL DEFAULT 1, name TEXT NOT NULL, os TEXT,
        kind TEXT NOT NULL, token_hash TEXT NOT NULL, created_at TEXT NOT NULL, created_by TEXT,
        last_seen TEXT, last_heartbeat TEXT, agent_version TEXT, log_sources TEXT,
        events_received INTEGER NOT NULL DEFAULT 0, events_processed INTEGER NOT NULL DEFAULT 0,
        errors INTEGER NOT NULL DEFAULT 0, last_error TEXT, enabled INTEGER NOT NULL DEFAULT 1,
        criticality TEXT);

    CREATE TABLE IF NOT EXISTS imports (
        id TEXT PRIMARY KEY, org_id INTEGER NOT NULL DEFAULT 1, filename TEXT NOT NULL, stored_name TEXT,
        sha256 TEXT NOT NULL, size INTEGER NOT NULL, detected_format TEXT, detection_confidence REAL,
        format TEXT, timezone TEXT, status TEXT NOT NULL, total_records INTEGER DEFAULT 0,
        processed_records INTEGER DEFAULT 0, parsed INTEGER DEFAULT 0, failed INTEGER DEFAULT 0,
        duplicates INTEGER DEFAULT 0, new_events INTEGER DEFAULT 0, incidents_created INTEGER DEFAULT 0,
        incidents_updated INTEGER DEFAULT 0, error TEXT, duplicate_of TEXT, created_by TEXT,
        created_at TEXT NOT NULL, completed_at TEXT);
    CREATE INDEX IF NOT EXISTS ix_imports_sha ON imports(org_id, sha256);

    CREATE TABLE IF NOT EXISTS events (
        id TEXT PRIMARY KEY, org_id INTEGER NOT NULL DEFAULT 1, ts TEXT NOT NULL, ingested_at TEXT NOT NULL,
        origin TEXT NOT NULL, source_type TEXT, source_id TEXT, import_id TEXT, host TEXT, os TEXT,
        user TEXT, src_ip TEXT, dst_ip TEXT, src_port INTEGER, dst_port INTEGER, protocol TEXT,
        category TEXT, action TEXT, outcome TEXT, process TEXT, url TEXT, domain TEXT,
        dedup_hash TEXT NOT NULL, body TEXT NOT NULL);
    CREATE UNIQUE INDEX IF NOT EXISTS ux_events_dedup ON events(org_id, dedup_hash);
    CREATE INDEX IF NOT EXISTS ix_events_cat_ts ON events(org_id, category, ts);
    CREATE INDEX IF NOT EXISTS ix_events_import ON events(import_id);

    CREATE TABLE IF NOT EXISTS incident_events (
        incident_id TEXT NOT NULL, event_id TEXT NOT NULL, PRIMARY KEY (incident_id, event_id));

    CREATE TABLE IF NOT EXISTS ingest_errors (
        id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL DEFAULT 1, ts TEXT NOT NULL,
        source_id TEXT, import_id TEXT, error TEXT NOT NULL, sample TEXT);

    CREATE TABLE IF NOT EXISTS rule_config (
        org_id INTEGER NOT NULL DEFAULT 1, rule_id TEXT NOT NULL, enabled INTEGER NOT NULL,
        thresholds TEXT NOT NULL, updated_by TEXT, updated_at TEXT, PRIMARY KEY (org_id, rule_id));

    CREATE TABLE IF NOT EXISTS settings_kv (
        org_id INTEGER NOT NULL DEFAULT 1, key TEXT NOT NULL, value TEXT NOT NULL,
        updated_by TEXT, updated_at TEXT, PRIMARY KEY (org_id, key));

    CREATE TABLE IF NOT EXISTS playbook_config (
        org_id INTEGER NOT NULL DEFAULT 1, playbook_id TEXT NOT NULL, enabled INTEGER NOT NULL,
        mode TEXT NOT NULL, policy TEXT NOT NULL, updated_by TEXT, updated_at TEXT,
        PRIMARY KEY (org_id, playbook_id));

    CREATE TABLE IF NOT EXISTS playbook_runs (
        id TEXT PRIMARY KEY, org_id INTEGER NOT NULL DEFAULT 1, playbook_id TEXT NOT NULL,
        incident_id TEXT, idempotency_key TEXT NOT NULL UNIQUE, mode TEXT NOT NULL, state TEXT NOT NULL,
        steps TEXT NOT NULL, started_at TEXT NOT NULL, finished_at TEXT, error TEXT, trigger TEXT,
        attempts INTEGER NOT NULL DEFAULT 1);
    CREATE INDEX IF NOT EXISTS ix_runs_incident ON playbook_runs(incident_id);

    CREATE TABLE IF NOT EXISTS response_actions (
        id TEXT PRIMARY KEY, org_id INTEGER NOT NULL DEFAULT 1, run_id TEXT, incident_id TEXT,
        action TEXT NOT NULL, target TEXT NOT NULL, adapter TEXT NOT NULL, status TEXT NOT NULL,
        confirmed INTEGER NOT NULL DEFAULT 0, detail TEXT, created_at TEXT NOT NULL,
        executed_at TEXT, expires_at TEXT, rolled_back_at TEXT, requested_by TEXT, data TEXT);

    CREATE TABLE IF NOT EXISTS approvals (
        id TEXT PRIMARY KEY, org_id INTEGER NOT NULL DEFAULT 1, run_id TEXT NOT NULL,
        action_id TEXT NOT NULL, incident_id TEXT, summary TEXT NOT NULL, status TEXT NOT NULL,
        requested_at TEXT NOT NULL, expires_at TEXT NOT NULL, decided_by TEXT, decided_at TEXT, reason TEXT);

    CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL DEFAULT 1, ts TEXT NOT NULL,
        actor TEXT NOT NULL, action TEXT NOT NULL, target_type TEXT, target_id TEXT,
        details TEXT, ip TEXT);
    CREATE INDEX IF NOT EXISTS ix_audit_ts ON audit_log(org_id, ts);
    """,
]


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime | None = None) -> str:
    return (dt or utcnow()).astimezone(timezone.utc).isoformat()


class Database:
    """Thin wrapper: one connection per call, a process-wide write lock, WAL journaling."""

    _locks: dict[str, threading.RLock] = {}

    def __init__(self, path: Path | str | None = None):
        self.path = Path(path or settings.db_path())
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = Database._locks.setdefault(str(self.path.resolve()), threading.RLock())
        self.migrate()

    def connect(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.path, timeout=15, check_same_thread=False)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON")
        return c

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        with self.lock:
            c = self.connect()
            try:
                yield c
                c.commit()
            except Exception:
                c.rollback()
                raise
            finally:
                c.close()

    def migrate(self) -> int:
        with self.lock:
            c = self.connect()
            try:
                c.execute("PRAGMA journal_mode=WAL")
                c.execute("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)")
                row = c.execute("SELECT MAX(version) FROM schema_version").fetchone()
                current = row[0] or 0
                if current == 0:
                    # A v1.0 database has the incidents table but no schema_version row.
                    has_inc = c.execute("SELECT name FROM sqlite_master WHERE name='incidents'").fetchone()
                    current = 1 if has_inc else 0
                    if has_inc:
                        c.execute("INSERT INTO schema_version VALUES (1)")
                for n, sql in enumerate(MIGRATIONS, start=1):
                    if n <= current:
                        continue
                    c.executescript(sql)
                    c.execute("INSERT INTO schema_version VALUES (?)", (n,))
                    current = n
                c.commit()
                return current
            finally:
                c.close()

    # ---- helpers ----
    def query(self, sql: str, params: tuple | list = ()) -> list[dict[str, Any]]:
        c = self.connect()
        try:
            return [dict(r) for r in c.execute(sql, params).fetchall()]
        finally:
            c.close()

    def one(self, sql: str, params: tuple | list = ()) -> dict[str, Any] | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def execute(self, sql: str, params: tuple | list = ()) -> int:
        with self.tx() as c:
            cur = c.execute(sql, params)
            return cur.rowcount

    # ---- audit ----
    def audit(self, actor: str, action: str, target_type: str = "", target_id: str = "",
              details: dict | None = None, ip: str | None = None, org_id: int = 1) -> None:
        self.execute("INSERT INTO audit_log (org_id, ts, actor, action, target_type, target_id, details, ip) "
                     "VALUES (?,?,?,?,?,?,?,?)",
                     (org_id, iso(), actor, action, target_type, target_id,
                      json.dumps(details or {}, default=str), ip))

    # ---- settings kv ----
    def get_setting(self, key: str, default: Any = None, org_id: int = 1) -> Any:
        row = self.one("SELECT value FROM settings_kv WHERE org_id=? AND key=?", (org_id, key))
        return json.loads(row["value"]) if row else default

    def set_setting(self, key: str, value: Any, actor: str, org_id: int = 1) -> None:
        self.execute("INSERT OR REPLACE INTO settings_kv (org_id, key, value, updated_by, updated_at) "
                     "VALUES (?,?,?,?,?)", (org_id, key, json.dumps(value), actor, iso()))


_default: Database | None = None


def get_db() -> Database:
    global _default
    if _default is None or str(_default.path) != str(settings.db_path()):
        _default = Database()
    return _default


def reset_default() -> None:
    global _default
    _default = None

"""Incident repository on the shared Database. Incidents are stored as validated JSON (model v1.1)
plus indexed columns for filtering/correlation. All reads are scoped by org_id."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from .db import Database, get_db, iso
from .models import Incident, IncidentPatch, utcnow


class IncidentStore:
    def __init__(self, path: Path | str | None = None, db: Database | None = None):
        self.db = db or (Database(path) if path else get_db())

    def upsert(self, inc: Incident) -> Incident:
        inc.updated_at = utcnow()
        with self.db.tx() as c:
            c.execute("""INSERT INTO incidents (id, created_at, status, severity, type, attack_id, body, org_id,
                         category, correlation_key, risk_score, last_seen, updated_at)
                         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                         ON CONFLICT(id) DO UPDATE SET status=excluded.status, severity=excluded.severity,
                         type=excluded.type, attack_id=excluded.attack_id, body=excluded.body,
                         category=excluded.category, correlation_key=excluded.correlation_key,
                         risk_score=excluded.risk_score, last_seen=excluded.last_seen, updated_at=excluded.updated_at""",
                      (inc.id, inc.created_at.isoformat(), inc.status.value, inc.severity.value, inc.type, inc.attack_id,
                       inc.model_dump_json(), inc.org_id, inc.category, inc.correlation_key, inc.risk_score,
                       inc.last_seen.isoformat() if inc.last_seen else None, iso(inc.updated_at)))
        return inc

    def get(self, incident_id: str, org_id: int | None = None) -> Incident | None:
        sql, params = "SELECT body FROM incidents WHERE id=?", [incident_id]
        if org_id is not None:
            sql += " AND org_id=?"
            params.append(org_id)
        row = self.db.one(sql, params)
        return Incident.model_validate_json(row["body"]) if row else None

    def list(self, limit: int = 200, org_id: int | None = None, **filters: Any) -> list[Incident]:
        return self.search(org_id=org_id, limit=limit, **filters)[0]

    def search(self, org_id: int | None = None, limit: int = 50, offset: int = 0, severity: str | None = None,
               status: str | None = None, category: str | None = None, q: str | None = None, host: str | None = None,
               user: str | None = None, origin: str | None = None, since: str | None = None, until: str | None = None,
               sort: str = "created_at", order: str = "desc", open_only: bool = False) -> tuple[list[Incident], int]:
        where, params = ["1=1"], []
        if org_id is not None:
            where.append("org_id=?"); params.append(org_id)
        for col, val in (("severity", severity), ("status", status), ("category", category)):
            if val:
                vals = [v for v in val.split(",") if v]
                where.append(f"{col} IN ({','.join('?' * len(vals))})"); params.extend(vals)
        if open_only:
            where.append("status NOT IN ('resolved','false_positive')")
        if since:
            where.append("created_at>=?"); params.append(since)
        if until:
            where.append("created_at<=?"); params.append(until)
        for term, field in ((q, None), (host, "hosts"), (user, "users"), (origin, "origin")):
            if term:
                where.append("body LIKE ?"); params.append(f"%{term}%" if field is None else f'%"{field}":%{term}%')
        sort_col = {"created_at": "created_at", "severity": "CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
                    "WHEN 'medium' THEN 2 ELSE 1 END", "risk": "COALESCE(risk_score,0)", "last_seen": "COALESCE(last_seen, created_at)",
                    "status": "status"}.get(sort, "created_at")
        direction = "ASC" if order.lower() == "asc" else "DESC"
        w = " AND ".join(where)
        total = self.db.one(f"SELECT COUNT(*) n FROM incidents WHERE {w}", params)["n"]
        rows = self.db.query(f"SELECT body FROM incidents WHERE {w} ORDER BY {sort_col} {direction}, created_at DESC "
                             f"LIMIT ? OFFSET ?", params + [max(1, min(limit, 10_000)), max(0, offset)])
        return [Incident.model_validate_json(r["body"]) for r in rows], total

    def find_open_by_key(self, org_id: int, key: str, not_before: datetime) -> Incident | None:
        row = self.db.one("SELECT body FROM incidents WHERE org_id=? AND correlation_key=? AND "
                          "status NOT IN ('resolved','false_positive') AND COALESCE(last_seen, created_at)>=? "
                          "ORDER BY created_at DESC LIMIT 1", (org_id, key, not_before.isoformat()))
        return Incident.model_validate_json(row["body"]) if row else None

    def count_prior(self, org_id: int, entity_like: str, exclude_id: str | None, since: datetime) -> int:
        row = self.db.one("SELECT COUNT(*) n FROM incidents WHERE org_id=? AND correlation_key LIKE ? AND id<>? AND created_at>=?",
                          (org_id, f"%:{entity_like}", exclude_id or "", since.isoformat()))
        return row["n"] if row else 0

    def link_events(self, incident_id: str, event_ids: list[str]) -> int:
        with self.db.tx() as c:
            before = c.total_changes
            c.executemany("INSERT OR IGNORE INTO incident_events (incident_id, event_id) VALUES (?,?)",
                          [(incident_id, e) for e in event_ids])
            return c.total_changes - before

    def linked_event_ids(self, incident_id: str) -> set[str]:
        return {r["event_id"] for r in self.db.query("SELECT event_id FROM incident_events WHERE incident_id=?", (incident_id,))}

    def patch(self, incident_id: str, p: IncidentPatch) -> Incident | None:
        inc = self.get(incident_id)
        if not inc:
            return None
        if p.status:
            inc.status = p.status
        if p.severity:
            inc.severity = p.severity
        if p.report_path:
            inc.report_path = p.report_path
        inc.timeline.extend(p.add_timeline)
        return self.upsert(inc)

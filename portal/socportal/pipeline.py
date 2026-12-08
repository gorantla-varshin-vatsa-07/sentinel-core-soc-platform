"""The one processing pipeline every ingestion path feeds:

  ingestion -> validation -> parsing -> normalization -> dedup -> persistence -> detection -> correlation
  -> risk assessment -> incident create/update -> alerting policy (W1) -> playbook evaluation (W2)
  -> recurrence tracking -> audit -> dashboard (reads the DB)
"""
from __future__ import annotations

import json
import logging
from dataclasses import asdict, dataclass, field
from datetime import timedelta
from typing import Any

from . import settings
from .db import Database, iso
from .detectors import DETECTORS, Finding, OrgContext
from .events import NormalizedEvent
from .incidents import IncidentService
from .models import TimelineEvent, utcnow
from .playbooks import PlaybookEngine
from . import responders

log = logging.getLogger("socshield.pipeline")


@dataclass
class IngestContext:
    org_id: int = 1
    origin: str = "live"            # live | import | simulation
    source_id: str | None = None
    import_id: str | None = None
    actor: str = "system"
    run_playbooks: bool = True
    enrich: bool = True


@dataclass
class IngestSummary:
    received: int = 0
    stored: int = 0
    duplicates: int = 0
    invalid: int = 0
    findings: int = 0
    incidents_created: list[str] = field(default_factory=list)
    incidents_updated: list[str] = field(default_factory=list)
    playbook_runs: list[dict] = field(default_factory=list)
    recurrences: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def dict(self) -> dict:
        return asdict(self)


class Pipeline:
    def __init__(self, db: Database):
        self.db = db
        self.incidents = IncidentService(db)
        self.playbooks = PlaybookEngine(db, self.incidents)

    # ------------------------------------------------------------------ config
    def rule_config(self, org_id: int = 1) -> dict[str, dict]:
        rows = {r["rule_id"]: r for r in self.db.query("SELECT * FROM rule_config WHERE org_id=?", (org_id,))}
        out = {}
        for rid, d in DETECTORS.items():
            r = rows.get(rid)
            out[rid] = {"enabled": bool(r["enabled"]) if r else True,
                        "thresholds": {**d.defaults, **(json.loads(r["thresholds"]) if r else {})},
                        "updated_by": r["updated_by"] if r else None, "updated_at": r["updated_at"] if r else None}
        return out

    def org_context(self, org_id: int = 1) -> OrgContext:
        g = lambda k: {str(x).strip().lower() for x in (self.db.get_setting(k, [], org_id) or []) if str(x).strip()}  # noqa: E731
        return OrgContext(ioc_blocklist=g("ioc_blocklist"), privileged_users=g("privileged_users"),
                          scanner_allowlist=g("scanner_allowlist"))

    # ------------------------------------------------------------------ storage
    def _store(self, events: list[NormalizedEvent], ctx: IngestContext, s: IngestSummary) -> list[NormalizedEvent]:
        new: list[NormalizedEvent] = []
        horizon = utcnow() + timedelta(days=1)
        with self.db.tx() as c:
            for e in events:
                s.received += 1
                e.org_id, e.origin = ctx.org_id, ctx.origin  # type: ignore[assignment]
                e.source_id, e.import_id = ctx.source_id or e.source_id, ctx.import_id or e.import_id
                try:
                    e.finalize()
                except Exception as exc:
                    s.invalid += 1
                    s.errors.append(f"invalid event: {exc}")
                    continue
                if e.ts > horizon:
                    s.invalid += 1
                    s.errors.append(f"event timestamp {e.ts.isoformat()} is in the future; rejected")
                    continue
                cur = c.execute("INSERT OR IGNORE INTO events (id, org_id, ts, ingested_at, origin, source_type, source_id, import_id, "
                                "host, os, user, src_ip, dst_ip, src_port, dst_port, protocol, category, action, outcome, process, "
                                "url, domain, dedup_hash, body) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                (e.id, e.org_id, e.ts.isoformat(), iso(), e.origin, e.source_type, e.source_id, e.import_id,
                                 e.host, e.os, e.user, e.src_ip, e.dst_ip, e.src_port, e.dst_port, e.protocol, e.category,
                                 e.action, e.outcome, e.process, e.url, e.domain, e.dedup_hash(), e.model_dump_json()))
                if cur.rowcount:
                    new.append(e)
                else:
                    s.duplicates += 1
        s.stored = len(new)
        return new

    def _window_events(self, org_id: int, actions: set[str], start, end) -> list[NormalizedEvent]:
        ph = ",".join("?" * len(actions))
        rows = self.db.query(f"SELECT body FROM events WHERE org_id=? AND action IN ({ph}) AND ts BETWEEN ? AND ? "
                             f"ORDER BY ts LIMIT ?", [org_id, *actions, start.isoformat(), end.isoformat(),
                                                      settings.env_int("DETECTION_MAX_WINDOW_EVENTS", 50_000)])
        return [NormalizedEvent.model_validate_json(r["body"]) for r in rows]

    # ------------------------------------------------------------------ detection
    def detect(self, new: list[NormalizedEvent], org_id: int) -> list[Finding]:
        cfg = self.rule_config(org_id)
        octx = self.org_context(org_id)
        new_ids = {e.id for e in new}
        findings: list[Finding] = []
        for rid, d in DETECTORS.items():
            if not cfg[rid]["enabled"]:
                continue
            relevant = [e for e in new if e.action in d.actions]
            if not relevant:
                continue
            th = cfg[rid]["thresholds"]
            span = timedelta(seconds=max(int(th.get("window_seconds", 0) or 0), settings.correlation_window_seconds()))
            start = min(e.ts for e in relevant) - span
            end = max(e.ts for e in relevant) + span
            pool = {e.id: e for e in self._window_events(org_id, d.actions, start, end)}
            for e in relevant:
                pool.setdefault(e.id, e)
            for f in d.run(list(pool.values()), th, octx):
                if any(e.id in new_ids for e in f.events):   # only alert on findings that include new evidence
                    findings.append(f)
        return findings

    # ------------------------------------------------------------------ recurrence / prevention tracking
    async def track_recurrence(self, new: list[NormalizedEvent], ctx: IngestContext, s: IngestSummary) -> None:
        blocks = self.playbooks.active_blocks(ctx.org_id)
        if not blocks:
            return
        for b in blocks:
            hits = [e for e in new if (e.src_ip == b["target"] or e.dst_ip == b["target"]) and b["executed_at"]
                    and e.ts.isoformat() > b["executed_at"]]
            if not hits:
                continue
            inc = self.incidents.store.get(b["incident_id"])
            if not inc:
                continue
            enforced = bool(b["confirmed"])
            msg = (f"RECURRENCE: {len(hits)} new event(s) from {b['target']} after the block at {b['executed_at']}. "
                   + ("The block was confirmed by the adapter, so traffic is reaching the host another way or the rule is "
                      "ineffective — verify the firewall." if enforced else
                      "Expected: the block was MOCK/not enforced, so traffic is not actually stopped."))
            inc.timeline.append(TimelineEvent(step="recurrence", actor="system", status="error" if enforced else "info",
                                              detail=msg, data={"action_id": b["id"], "events": len(hits)}))
            self.incidents.store.upsert(inc)
            self.db.audit("system", "response.recurrence", "response_action", b["id"], {"events": len(hits), "enforced": enforced},
                          org_id=ctx.org_id)
            r = await responders.notify_slack(responders.slack_message(inc, f":repeat: Activity continues from contained {b['target']} ({inc.id})"))
            s.recurrences.append({"incident_id": inc.id, "indicator": b["target"], "events": len(hits), "enforced": enforced,
                                  "notified": r["mode"]})

    async def indicator_change(self, inc, ctx: IngestContext, s: IngestSummary) -> None:
        """A new brute-force incident hitting the same hosts/accounts as a recently contained one, from a different
        source: the attacker may have switched indicators."""
        if inc.category != "brute_force":
            return
        since = (utcnow() - timedelta(hours=settings.env_int("RECURRENCE_LOOKBACK_HOURS", 24))).isoformat()
        for b in self.playbooks.active_blocks(ctx.org_id) + self.db.query(
                "SELECT * FROM response_actions WHERE org_id=? AND action='block_ip' AND status IN ('rolled_back','expired') "
                "AND executed_at>=?", (ctx.org_id, since)):
            prev = self.incidents.store.get(b["incident_id"])
            if not prev or prev.id == inc.id or b["target"] in {i.value for i in inc.iocs}:
                continue
            overlap = (set(prev.hosts) & set(inc.hosts)) | (set(prev.users) & set(inc.users))
            if not overlap:
                continue
            note = (f"POSSIBLE INDICATOR CHANGE: same target(s) {', '.join(sorted(overlap))} as {prev.id} "
                    f"(source {b['target']} was blocked); new source {inc.iocs[0].value if inc.iocs else '?'}")
            for target in (inc, prev):
                target.timeline.append(TimelineEvent(step="recurrence", actor="system", status="error", detail=note,
                                                     data={"related": prev.id if target is inc else inc.id}))
                self.incidents.store.upsert(target)
            await responders.notify_slack(responders.slack_message(inc, f":repeat: Attacker may have changed IP: {inc.id} relates to {prev.id}"))
            s.recurrences.append({"incident_id": inc.id, "related": prev.id, "type": "indicator_change"})
            self.db.audit("system", "incident.indicator_change", "incident", inc.id, {"related": prev.id}, org_id=ctx.org_id)
            return

    # ------------------------------------------------------------------ entry point
    async def ingest(self, events: list[NormalizedEvent], ctx: IngestContext) -> IngestSummary:
        s = IngestSummary()
        new = self._store(events, ctx, s)
        if new:
            await self.track_recurrence(new, ctx, s)
            findings = self.detect(new, ctx.org_id)
            s.findings = len(findings)
            for f in findings:
                try:
                    inc, what = await self.incidents.apply_finding(f, ctx.org_id, ctx.origin, ctx.import_id, ctx.source_id, ctx.enrich)
                except Exception as exc:
                    log.exception("incident creation failed")
                    s.errors.append(f"incident creation failed for {f.rule_id}: {exc}")
                    continue
                if what == "unchanged":
                    continue
                (s.incidents_created if what == "created" else s.incidents_updated).append(inc.id)
                if what == "created":
                    await self.indicator_change(inc, ctx, s)
                inc = await self.incidents.alerting_policy(inc, reason=f"{what} by {f.rule_id}")
                if ctx.run_playbooks:
                    try:
                        s.playbook_runs += await self.playbooks.evaluate(inc, trigger=f"incident {what}")
                    except Exception as exc:
                        log.exception("playbook evaluation failed")
                        s.errors.append(f"playbook evaluation failed: {exc}")
        self._update_counters(ctx, s)
        return s

    def _update_counters(self, ctx: IngestContext, s: IngestSummary) -> None:
        if ctx.source_id:
            self.db.execute("UPDATE sources SET events_received=events_received+?, events_processed=events_processed+?, "
                            "last_seen=?, errors=errors+? WHERE id=?",
                            (s.received, s.stored, iso(), s.invalid, ctx.source_id))
        for err in s.errors[:20]:
            self.record_error(ctx.org_id, err, source_id=ctx.source_id, import_id=ctx.import_id)

    def record_error(self, org_id: int, error: str, source_id: str | None = None, import_id: str | None = None,
                     sample: str | None = None) -> None:
        self.db.execute("INSERT INTO ingest_errors (org_id, ts, source_id, import_id, error, sample) VALUES (?,?,?,?,?,?)",
                        (org_id, iso(), source_id, import_id, error[:500], (sample or "")[:300]))
        if source_id:
            self.db.execute("UPDATE sources SET last_error=? WHERE id=?", (error[:300], source_id))

    def purge_old_events(self, org_id: int = 1) -> int:
        days = int(self.db.get_setting("retention_days", settings.retention_days(), org_id))
        cutoff = (utcnow() - timedelta(days=days)).isoformat()
        with self.db.tx() as c:
            n = c.execute("DELETE FROM events WHERE org_id=? AND ingested_at<? AND id NOT IN (SELECT event_id FROM incident_events)",
                          (org_id, cutoff)).rowcount
        return n


def stats_snapshot(db: Database, org_id: int = 1) -> dict[str, Any]:
    q = lambda sql, *p: db.query(sql, (org_id, *p))  # noqa: E731
    return {"events": q("SELECT COUNT(*) n FROM events WHERE org_id=?")[0]["n"]}

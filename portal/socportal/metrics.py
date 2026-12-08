"""Dashboard and SOC metrics, computed only from stored records.

MTTD  = detected_at - first_seen        (first related event -> incident created). Live + simulation only:
                                          imports are historical, so their detection delay is not meaningful.
MTTA  = acknowledged_at - detected_at   (first analyst acknowledge/investigate/escalate)
MTTR  = (contained_at or closed_at) - detected_at
"""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from statistics import mean
from typing import Any

from . import settings
from .db import Database
from .store import IncidentStore


def _secs(a: datetime | None, b: datetime | None) -> float | None:
    if not a or not b:
        return None
    return max(0.0, (b - a).total_seconds())


def _avg(xs: list[float | None]) -> float | None:
    v = [x for x in xs if x is not None]
    return round(mean(v), 1) if v else None


def overview(db: Database, org_id: int) -> dict[str, Any]:
    incs = IncidentStore(db=db).list(10_000, org_id=org_id)
    now = datetime.now(timezone.utc)
    days = [(now - timedelta(days=i)).date().isoformat() for i in range(13, -1, -1)]
    trend = {d: Counter() for d in days}
    for i in incs:
        d = i.created_at.date().isoformat()
        if d in trend:
            trend[d][i.severity.value] += 1
    ev_total = db.one("SELECT COUNT(*) n FROM events WHERE org_id=?", (org_id,))["n"]
    ev_by_origin = {r["origin"]: r["n"] for r in db.query("SELECT origin, COUNT(*) n FROM events WHERE org_id=? GROUP BY origin", (org_id,))}
    errors_24h = db.one("SELECT COUNT(*) n FROM ingest_errors WHERE org_id=? AND ts>=?",
                        (org_id, (now - timedelta(hours=24)).isoformat()))["n"]
    runs = Counter(r["state"] for r in db.query("SELECT state FROM playbook_runs WHERE org_id=?", (org_id,)))
    actions = Counter(f"{r['status']}{'_enforced' if r['confirmed'] else ''}"
                      for r in db.query("SELECT status, confirmed FROM response_actions WHERE org_id=?", (org_id,)))
    pending = db.one("SELECT COUNT(*) n FROM approvals WHERE org_id=? AND status='pending'", (org_id,))["n"]
    stale = settings.heartbeat_stale_seconds()
    sources = []
    for s in db.query("SELECT id, name, os, kind, last_heartbeat, last_seen, events_received, errors, last_error, enabled "
                      "FROM sources WHERE org_id=?", (org_id,)):
        sources.append({**s, "status": source_status(s, stale)})
    audit_24h = db.one("SELECT COUNT(*) n FROM audit_log WHERE org_id=? AND ts>=?", (org_id, (now - timedelta(hours=24)).isoformat()))["n"]
    return {
        "incidents": {"total": len(incs), "open": sum(1 for i in incs if not i.status.is_closed),
                      "high_critical_open": sum(1 for i in incs if not i.status.is_closed and i.severity.value in ("high", "critical")),
                      "by_severity": Counter(i.severity.value for i in incs),
                      "by_category": Counter(i.category or i.type for i in incs),
                      "by_status": Counter(i.status.value for i in incs),
                      "recent": [{"id": i.id, "title": i.title, "severity": i.severity.value, "status": i.status.value,
                                  "risk_score": i.risk_score, "created_at": i.created_at.isoformat(), "origin": i.origin}
                                 for i in incs[:8]]},
        "trend": [{"date": d, **trend[d]} for d in days],
        "events": {"total": ev_total, "by_origin": ev_by_origin},
        "ingest_errors_24h": errors_24h,
        "sources": sources,
        "playbooks": {"runs_by_state": runs, "pending_approvals": pending},
        "response_actions": actions,
        "audit_events_24h": audit_24h,
        "env": settings.env_label(),
        "modes": modes(),
    }


def source_status(s: dict, stale: int) -> str:
    if not s.get("enabled", 1):
        return "disabled"
    hb = s.get("last_heartbeat") or s.get("last_seen")
    if not hb:
        return "not_connected"
    age = (datetime.now(timezone.utc) - datetime.fromisoformat(hb)).total_seconds()
    return "connected" if age <= stale else "stale"


def modes() -> dict[str, str]:
    ti = settings.env("ENRICHMENT_MODE", "auto")
    keys = {k: bool(settings.env(v)) for k, v in (("virustotal", "VIRUSTOTAL_API_KEY"), ("abuseipdb", "ABUSEIPDB_API_KEY"),
                                                   ("urlhaus", "URLHAUS_AUTH_KEY"))}
    def ti_mode(k):
        if ti == "off":
            return "off"
        if ti == "mock":
            return "mock"
        return "live" if keys[k] else "not configured"
    adapter = settings.response_adapter()
    return {"response_adapter": adapter,
            "iptables_mode": settings.env("IPTABLES_MODE", "mock") if adapter == "runner" else "n/a",
            "slack": "live" if settings.env("SLACK_WEBHOOK_URL") else "mock (outbox)",
            "ticketing": "webhook" if settings.env("TICKETING_WEBHOOK_URL") else "jira" if settings.env("JIRA_API_TOKEN") else "not configured",
            "ai_assistant": "configured" if settings.env("LLM_API_KEY") and settings.env("LLM_API_URL") else "not configured",
            **{f"ti_{k}": ti_mode(k) for k in keys}}


def soc_metrics(db: Database, org_id: int) -> dict[str, Any]:
    incs = IncidentStore(db=db).list(10_000, org_id=org_id)
    realtime = [i for i in incs if i.origin in ("live", "simulation")]
    per_rule: dict[str, Counter] = defaultdict(Counter)
    for i in incs:
        r = per_rule[i.rule_id or i.type]
        r["incidents"] += 1
        if i.status.value == "false_positive":
            r["false_positive"] += 1
        if i.status.is_closed:
            r["closed"] += 1
        if i.status.value == "resolved":
            r["true_positive"] += 1
    rules = [{"rule_id": k, **v, "fp_rate": round(v["false_positive"] / v["closed"], 2) if v["closed"] else None}
             for k, v in sorted(per_rule.items())]
    now = datetime.now(timezone.utc)
    vol = {r["d"]: r["n"] for r in db.query("SELECT substr(ingested_at,1,10) d, COUNT(*) n FROM events WHERE org_id=? "
                                             "AND ingested_at>=? GROUP BY d", (org_id, (now - timedelta(days=14)).isoformat()))}
    errs = {r["d"]: r["n"] for r in db.query("SELECT substr(ts,1,10) d, COUNT(*) n FROM ingest_errors WHERE org_id=? "
                                              "AND ts>=? GROUP BY d", (org_id, (now - timedelta(days=14)).isoformat()))}
    days = [(now - timedelta(days=i)).date().isoformat() for i in range(13, -1, -1)]
    fps = [{"id": i.id, "title": i.title, "rule_id": i.rule_id, "closure_reason": i.closure_reason,
            "closed_at": i.closed_at.isoformat() if i.closed_at else None} for i in incs if i.status.value == "false_positive"][:50]
    return {
        "definitions": {"mttd": "detected_at - first_seen (live and simulated incidents only)",
                        "mtta": "acknowledged_at - detected_at", "mttr": "(contained_at or closed_at) - detected_at"},
        "mttd_seconds": _avg([_secs(i.first_seen, i.detected_at) for i in realtime]),
        "mtta_seconds": _avg([_secs(i.detected_at, i.acknowledged_at) for i in incs]),
        "mttr_seconds": _avg([_secs(i.detected_at, i.contained_at or i.closed_at) for i in incs]),
        "samples": {"mttd": sum(1 for i in realtime if i.first_seen and i.detected_at),
                    "mtta": sum(1 for i in incs if i.acknowledged_at), "mttr": sum(1 for i in incs if i.contained_at or i.closed_at)},
        "rules": rules,
        "false_positives": fps,
        "playbook_outcomes": Counter(r["state"] for r in db.query("SELECT state FROM playbook_runs WHERE org_id=?", (org_id,))),
        "volume": [{"date": d, "events": vol.get(d, 0), "errors": errs.get(d, 0)} for d in days],
        "imports": db.query("SELECT status, COUNT(*) n, SUM(new_events) events, SUM(failed) failed FROM imports WHERE org_id=? "
                            "GROUP BY status", (org_id,)),
        "note": "No response-time improvement is claimed; these are measured values from stored timestamps.",
    }


def dumps(o: Any) -> str:
    return json.dumps(o, default=str)

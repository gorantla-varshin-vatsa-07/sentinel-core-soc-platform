"""Incident lifecycle: create/update from findings (correlation), analyst transitions, notes, assignment,
alerting policy (Workflow 1), reports and the ATT&CK layer."""
from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

from . import assistant, enrichment, responders, scoring, settings
from .db import Database
from .detectors import Finding
from .models import (TRANSITIONS, ChecklistItem, Incident, IncidentIOC, Note, Severity, Status, TimelineEvent,
                     new_incident_id, utcnow)
from .store import IncidentStore

log = logging.getLogger("socshield.incidents")

CATEGORY_TYPE = {"brute_force": "brute_force", "recon": "network_recon", "phishing": "phishing", "ransomware": "ransomware",
                 "c2": "command_and_control", "privesc": "privilege_escalation", "persistence": "persistence"}


class TransitionError(ValueError):
    pass


class IncidentService:
    def __init__(self, db: Database):
        self.db = db
        self.store = IncidentStore(db=db)

    # ------------------------------------------------------------------ context
    def asset_criticality(self, org_id: int, hosts: list[str]) -> str:
        table = self.db.get_setting("asset_criticality", {}, org_id) or {}
        src = {r["name"]: r["criticality"] for r in self.db.query(
            "SELECT name, criticality FROM sources WHERE org_id=? AND criticality IS NOT NULL", (org_id,))}
        levels = [table.get(h) or src.get(h) for h in hosts]
        levels = [x for x in levels if x]
        order = ["low", "medium", "high", "critical"]
        return max(levels, key=order.index) if levels else settings.env("DEFAULT_ASSET_CRITICALITY", "medium")

    # ------------------------------------------------------------------ findings -> incidents
    async def apply_finding(self, f: Finding, org_id: int, origin: str, import_id: str | None,
                            source_id: str | None, enrich: bool = True) -> tuple[Incident, str]:
        """Returns (incident, 'created'|'updated'|'unchanged'). Repeated events correlate into one incident."""
        key = f"{f.rule_id}:{f.entity}"
        window = timedelta(seconds=settings.correlation_window_seconds())
        existing = self.store.find_open_by_key(org_id, key, f.first_seen - window)
        event_ids = [e.id for e in f.events]
        if existing:
            new_ids = set(event_ids) - self.store.linked_event_ids(existing.id)
            if not new_ids:
                return existing, "unchanged"
            return self._update(existing, f, new_ids, import_id, source_id), "updated"
        return await self._create(f, key, org_id, origin, import_id, source_id, enrich), "created"

    def _iocs(self, f: Finding, ti: list[dict]) -> list[IncidentIOC]:
        best: dict[str, dict] = {}
        for t in ti:
            if t.get("status") == "ok" and t.get("score_hint") is not None:
                if t["ioc"] not in best or t["score_hint"] > best[t["ioc"]]["score_hint"]:
                    best[t["ioc"]] = t
        out = []
        for i in f.iocs:
            if not i.get("value"):
                continue
            b = best.get(i["value"])
            out.append(IncidentIOC(type=i["type"], value=i["value"], role=i.get("role"),
                                   score=b["score_hint"] if b else None,
                                   verdict=(f"{b['source']} [{b['mode']}]" if b else None)))
        return out

    async def _create(self, f: Finding, key: str, org_id: int, origin: str, import_id, source_id, enrich: bool) -> Incident:
        ti = await enrichment.enrich_iocs(f.iocs) if enrich else []
        crit = self.asset_criticality(org_id, f.hosts)
        prior = self.store.count_prior(org_id, f.entity, None, utcnow() - timedelta(days=30))
        a = scoring.assess(f, crit, ti, prior)
        now = utcnow()
        inc = Incident(
            id=new_incident_id(now), org_id=org_id, type=CATEGORY_TYPE.get(f.category, f.category), title=f.title,
            severity=Severity(a.severity), attack_id=f.attack_id, attack_name=f.attack_name or None,
            attack_tactic=f.tactic or None, status=Status.new, host=(f.hosts[0] if f.hosts else None),
            category=f.category, rule_id=f.rule_id, rule_version=f.rule_version, confidence=a.confidence,
            confidence_label=scoring.confidence_label(a.confidence), severity_reason=a.severity_reason,
            risk_score=a.risk_score, risk_reason=a.explanation, risk_factors=a.factors,
            verdict=f.basis, evidence={**f.evidence, "asset_criticality": crit, "prior_incidents_30d": prior},
            rationale=f.rationale, first_seen=f.first_seen, last_seen=f.last_seen, detected_at=now,
            hosts=f.hosts, users=f.users, event_count=len(f.events), correlation_key=key, origin=origin,
            import_ids=[import_id] if import_id else [], source_ids=[source_id] if source_id else [],
            threat_intel=ti, iocs=self._iocs(f, ti),
            checklist=[ChecklistItem(item=x) for x in assistant.guidance(f.category)["checklist"]],
        )
        inc.timeline += [
            TimelineEvent(ts=f.first_seen, step="first_event", actor="system", status="info",
                          detail=f"First related event observed ({origin})"),
            TimelineEvent(step="detect", actor="system", detail=f"{f.rule_id} v{f.rule_version} fired: {f.rationale}"),
        ]
        if ti:
            inc.timeline.append(TimelineEvent(step="enrich", actor="system",
                                              detail="; ".join(f"{t['source']}[{t['mode']}] {t['status']}: {t['summary']}" for t in ti)[:900],
                                              data={"results": ti}))
        inc.timeline.append(TimelineEvent(step="score", actor="system", detail=a.explanation))
        self.store.upsert(inc)
        self.store.link_events(inc.id, [e.id for e in f.events])
        self.db.audit("system", "incident.created", "incident", inc.id,
                      {"rule": f.rule_id, "severity": inc.severity.value, "risk": inc.risk_score, "origin": origin}, org_id=org_id)
        return inc

    def _update(self, inc: Incident, f: Finding, new_ids: set[str], import_id, source_id) -> Incident:
        self.store.link_events(inc.id, list(new_ids))
        total = len(self.store.linked_event_ids(inc.id))
        inc.event_count = total
        inc.correlation_count += 1
        inc.first_seen = min(inc.first_seen or f.first_seen, f.first_seen)
        inc.last_seen = max(inc.last_seen or f.last_seen, f.last_seen)
        inc.hosts = sorted(set(inc.hosts) | set(f.hosts))
        inc.users = sorted(set(inc.users) | set(f.users))
        if import_id and import_id not in inc.import_ids:
            inc.import_ids.append(import_id)
        if source_id and source_id not in inc.source_ids:
            inc.source_ids.append(source_id)
        old_sev = inc.severity.value
        crit = self.asset_criticality(inc.org_id, inc.hosts)
        prior = self.store.count_prior(inc.org_id, f.entity, inc.id, utcnow() - timedelta(days=30))
        a = scoring.assess(f, crit, inc.threat_intel, prior, event_count=total)
        # severity and confidence never silently drop on correlation; risk is recomputed
        order = ["low", "medium", "high", "critical"]
        if order.index(a.severity) > order.index(old_sev):
            inc.severity = Severity(a.severity)
            inc.severity_reason = a.severity_reason
        inc.confidence = max(inc.confidence or 0, a.confidence)
        inc.confidence_label = scoring.confidence_label(inc.confidence)
        inc.risk_score = max(inc.risk_score or 0, a.risk_score)
        inc.risk_factors, inc.risk_reason = a.factors, a.explanation
        inc.rationale = f.rationale
        for k, v in f.evidence.items():
            if isinstance(v, (int, float)) and not isinstance(v, bool) and isinstance(inc.evidence.get(k), (int, float)):
                inc.evidence[k] = max(v, inc.evidence[k])
            else:
                inc.evidence[k] = v
        known = {(i.type, i.value) for i in inc.iocs}
        for i in self._iocs(f, inc.threat_intel):
            if (i.type, i.value) not in known:
                inc.iocs.append(i)
        if f.compromise and f.attack_id:
            inc.title = f.title
        inc.timeline.append(TimelineEvent(step="correlate", actor="system",
                                          detail=f"{len(new_ids)} new event(s) correlated (total {total}); risk {inc.risk_score}"
                                                 + (f"; severity raised {old_sev} -> {inc.severity.value}" if inc.severity.value != old_sev else "")))
        self.store.upsert(inc)
        self.db.audit("system", "incident.correlated", "incident", inc.id, {"new_events": len(new_ids)}, org_id=inc.org_id)
        return inc

    # ------------------------------------------------------------------ Workflow 1 alerting policy
    def alert_min_severity(self, org_id: int) -> str:
        return (self.db.get_setting("alerting", {}, org_id) or {}).get("min_severity", settings.env("ALERT_MIN_SEVERITY", "high"))

    async def alerting_policy(self, inc: Incident, reason: str) -> Incident:
        """High/Critical incidents: notify, open external ticket (if configured), generate the PDF report.
        Each severity level notifies once, so correlation updates don't spam."""
        if not scoring.severity_at_least(inc.severity.value, self.alert_min_severity(inc.org_id)):
            return inc
        marker = f"alert:{inc.severity.value}"
        if any(t.data.get("marker") == marker for t in inc.timeline):
            return inc
        s = await responders.notify_slack(responders.slack_message(inc))
        inc.timeline.append(TimelineEvent(step="notify", actor="system", status="ok" if s["status"] == "ok" else "error",
                                          detail=f"[{s['mode']}] {s['detail']} ({reason})", data={"marker": marker, "channel": "slack"}))
        if not any(t.step == "ticket" for t in inc.timeline):
            t = await responders.create_external_ticket(inc)
            inc.timeline.append(TimelineEvent(step="ticket", actor="system",
                                              status={"ok": "ok", "skipped": "skipped"}.get(t["status"], "error"),
                                              detail=f"[{t['mode']}] {t['detail']}"))
        self.store.upsert(inc)
        self.db.audit("system", "incident.alerted", "incident", inc.id, {"slack": s["mode"], "status": s["status"]}, org_id=inc.org_id)
        return self.generate_report(inc, actor="system")

    # ------------------------------------------------------------------ analyst actions
    def transition(self, inc: Incident, to: Status, actor: str, reason: str | None = None) -> Incident:
        if to.value == inc.status.value:
            return inc
        if to.value not in TRANSITIONS.get(inc.status.value, set()):
            raise TransitionError(f"cannot move incident from {inc.status.value} to {to.value}")
        if to.is_closed and not (reason and reason.strip()):
            raise TransitionError("closing an incident requires a closure reason")
        now = utcnow()
        prev = inc.status.value
        inc.status = to
        if to == Status.acknowledged and not inc.acknowledged_at:
            inc.acknowledged_at = now
        if to in (Status.investigating, Status.escalated) and not inc.acknowledged_at:
            inc.acknowledged_at = now
        if to == Status.contained and not inc.contained_at:
            inc.contained_at = now
        if to.is_closed:
            inc.closed_at, inc.closure_reason = now, reason.strip()
            inc.outcome = "true_positive" if to == Status.resolved else "false_positive"
        if prev in ("resolved", "false_positive"):
            inc.closed_at, inc.outcome = None, None
            inc.timeline.append(TimelineEvent(step="reopen", actor=actor, status="info", detail=f"Reopened: {reason or 'no reason given'}"))
        inc.timeline.append(TimelineEvent(step="status", actor=actor, status="info",
                                          detail=f"Status {prev} -> {to.value}" + (f": {reason}" if reason else "")))
        self.store.upsert(inc)
        self.db.audit(actor, "incident.status", "incident", inc.id, {"from": prev, "to": to.value, "reason": reason}, org_id=inc.org_id)
        return inc

    def assign(self, inc: Incident, assignee: str | None, actor: str) -> Incident:
        inc.assignee = assignee or None
        inc.timeline.append(TimelineEvent(step="assign", actor=actor, status="info", detail=f"Assigned to {assignee or 'nobody'}"))
        self.store.upsert(inc)
        self.db.audit(actor, "incident.assign", "incident", inc.id, {"assignee": assignee}, org_id=inc.org_id)
        return inc

    def add_note(self, inc: Incident, text: str, actor: str) -> Incident:
        inc.notes.append(Note(author=actor, text=text.strip()[:5000]))
        inc.timeline.append(TimelineEvent(step="note", actor=actor, status="info", detail=text.strip()[:200]))
        self.store.upsert(inc)
        self.db.audit(actor, "incident.note", "incident", inc.id, {}, org_id=inc.org_id)
        return inc

    def set_checklist(self, inc: Incident, index: int, done: bool, actor: str) -> Incident:
        if not 0 <= index < len(inc.checklist):
            raise TransitionError("checklist index out of range")
        inc.checklist[index].done, inc.checklist[index].done_by = done, actor if done else None
        self.store.upsert(inc)
        return inc

    # ------------------------------------------------------------------ reports & ATT&CK
    def generate_report(self, inc: Incident, actor: str) -> Incident:
        from socreports import generate_incident_report
        out = settings.reports_dir()
        actions = self.db.query("SELECT action, target, adapter, status, confirmed, detail, created_at, executed_at, expires_at "
                                "FROM response_actions WHERE incident_id=? ORDER BY created_at", (inc.id,))
        runs = self.db.query("SELECT playbook_id, mode, state, started_at FROM playbook_runs WHERE incident_id=?", (inc.id,))
        path = generate_incident_report(inc, out, actions=actions, runs=runs,
                                        guidance=assistant.guidance(inc.category))
        inc.report_path = str(path)
        inc.timeline.append(TimelineEvent(step="report", actor=actor, detail=f"PDF report generated: {path.name}",
                                          data={"report_path": str(path)}))
        self.store.upsert(inc)
        self.db.audit(actor, "incident.report", "incident", inc.id, {"path": path.name}, org_id=inc.org_id)
        self.refresh_navigator(inc.org_id)
        return inc

    def refresh_navigator(self, org_id: int = 1) -> dict[str, Any]:
        from socdash import write_layer
        incs = self.store.list(10_000, org_id=org_id)
        path = write_layer(incs, settings.navigator_layer_path())
        return {"path": str(path), "techniques": sorted({i.attack_id for i in incs if i.attack_id})}

    def related(self, inc: Incident, limit: int = 10) -> list[dict]:
        terms = {i.value for i in inc.iocs if i.type in ("ip", "domain", "account")} | set(inc.hosts)
        out = []
        for other in self.store.list(500, org_id=inc.org_id):
            if other.id == inc.id:
                continue
            shared = terms & ({i.value for i in other.iocs} | set(other.hosts))
            if shared:
                out.append({"id": other.id, "title": other.title, "severity": other.severity.value, "status": other.status.value,
                            "shared": sorted(shared)[:5], "created_at": other.created_at.isoformat()})
        return out[:limit]

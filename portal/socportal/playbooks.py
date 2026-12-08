"""SOAR playbook engine (Workflow 2).

Run state machine
    running -> awaiting_approval -> running -> succeeded | partial | failed
    running -> dry_run_completed            (mode=dry_run: every action is simulated, nothing is called)
    awaiting_approval -> rejected | expired
Step states: pending, running, succeeded, failed, skipped, dry_run, awaiting_approval

Selection: a playbook runs when the incident's category matches and severity/confidence meet the playbook's
minimums. Idempotency key = playbook:incident:severity, so repeated events never re-run a playbook unless the
incident escalates. Every run (success, failure, approval, dry run) is persisted and audited.

Containment policy (per playbook, Settings -> Playbooks):
    require_approval (default true)   disruptive actions wait for an approver
    auto_contain     (default false)  narrowly scoped automatic action when ALL of:
                                      risk >= min_risk, confidence >= min_confidence, target not allowlisted
    block_ttl_minutes (default 60)    every block expires and is rolled back automatically
"""
from __future__ import annotations

import asyncio
import json
import logging
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from . import responders, scoring, settings
from .db import Database, iso
from .incidents import IncidentService
from .models import Incident, Status, TimelineEvent, utcnow

log = logging.getLogger("socshield.playbooks")


@dataclass
class PlaybookDef:
    id: str
    name: str
    version: str
    categories: list[str]
    min_severity: str
    min_confidence: int
    description: str
    response_action: str | None          # block_ip | block_domain | isolate_host | disable_account | None
    target_role: str | None              # which IOC role the action targets
    steps: list[str] = field(default_factory=lambda: ["validate", "collect_evidence", "enrich", "evaluate_risk",
                                                       "notify", "contain", "report"])

    def describe(self, cfg: dict) -> dict:
        return {"id": self.id, "name": self.name, "version": self.version, "categories": self.categories,
                "trigger": f"category in {self.categories} AND severity >= {self.min_severity} AND confidence >= {self.min_confidence}",
                "min_severity": self.min_severity, "min_confidence": self.min_confidence, "description": self.description,
                "response_action": self.response_action, "steps": self.steps, **cfg}


PLAYBOOKS: dict[str, PlaybookDef] = {p.id: p for p in [
    PlaybookDef("PB-BF-001", "Brute-force response", "2.0", ["brute_force"], "medium", 50,
                "Enrich the source IP, notify, and temporarily block it (approval or narrow auto-policy); track recurrence.",
                "block_ip", "source"),
    PlaybookDef("PB-NET-001", "External scan response", "1.0", ["recon"], "medium", 60,
                "Notify and propose a temporary perimeter block of an external scanning source.", "block_ip", "source"),
    PlaybookDef("PB-PHISH-001", "Malicious URL response", "1.0", ["phishing"], "medium", 50,
                "Enrich the domain/URL, notify, and propose a DNS/proxy block (no adapter shipped: recorded for manual action).",
                "block_domain", "domain"),
    PlaybookDef("PB-RANSOM-001", "Ransomware containment", "1.0", ["ransomware"], "high", 60,
                "Notify immediately and request approval to isolate the host.", "isolate_host", "host"),
    PlaybookDef("PB-C2-001", "Suspicious outbound response", "1.0", ["c2"], "medium", 60,
                "Enrich the destination, notify, and propose an egress block of the destination IP.", "block_ip", "destination"),
    PlaybookDef("PB-PRIV-001", "Privilege change review", "1.0", ["privesc"], "medium", 50,
                "Notify and request approval to disable the account.", "disable_account", "account"),
    PlaybookDef("PB-PERS-001", "Persistence review", "1.0", ["persistence"], "medium", 50,
                "Notify and attach removal guidance. No automatic response.", None, None),
]}

DEFAULT_POLICY = {"require_approval": True, "auto_contain": False, "min_risk": 85, "min_confidence": 80,
                  "block_ttl_minutes": 60, "approval_ttl_hours": 24}
DISRUPTIVE = {"block_ip", "block_domain", "isolate_host", "disable_account"}


def _now() -> datetime:
    return datetime.now(timezone.utc)


class PlaybookEngine:
    def __init__(self, db: Database, incidents: IncidentService):
        self.db = db
        self.incidents = incidents

    # ------------------------------------------------------------------ config
    def config(self, pb_id: str, org_id: int = 1) -> dict:
        row = self.db.one("SELECT enabled, mode, policy FROM playbook_config WHERE org_id=? AND playbook_id=?", (org_id, pb_id))
        if not row:
            active = settings.env_csv("PLAYBOOK_ACTIVE", "PB-BF-001")   # playbooks that start in active (mock-adapter) mode
            return {"enabled": True, "mode": "active" if pb_id in active else settings.playbook_default_mode(),
                    "policy": dict(DEFAULT_POLICY)}
        return {"enabled": bool(row["enabled"]), "mode": row["mode"], "policy": {**DEFAULT_POLICY, **json.loads(row["policy"])}}

    def set_config(self, pb_id: str, actor: str, org_id: int = 1, enabled: bool | None = None, mode: str | None = None,
                   policy: dict | None = None) -> dict:
        if pb_id not in PLAYBOOKS:
            raise KeyError(pb_id)
        cur = self.config(pb_id, org_id)
        if mode is not None and mode not in ("dry_run", "active"):
            raise ValueError("mode must be dry_run or active")
        new = {"enabled": cur["enabled"] if enabled is None else enabled, "mode": mode or cur["mode"],
               "policy": {**cur["policy"], **{k: v for k, v in (policy or {}).items() if k in DEFAULT_POLICY}}}
        p = new["policy"]
        for k in ("min_risk", "min_confidence"):
            p[k] = max(0, min(100, int(p[k])))
        p["block_ttl_minutes"] = max(1, min(7 * 24 * 60, int(p["block_ttl_minutes"])))
        p["approval_ttl_hours"] = max(1, min(168, int(p["approval_ttl_hours"])))
        p["require_approval"], p["auto_contain"] = bool(p["require_approval"]), bool(p["auto_contain"])
        self.db.execute("INSERT OR REPLACE INTO playbook_config (org_id, playbook_id, enabled, mode, policy, updated_by, updated_at) "
                        "VALUES (?,?,?,?,?,?,?)", (org_id, pb_id, int(new["enabled"]), new["mode"], json.dumps(p), actor, iso()))
        self.db.audit(actor, "playbook.config", "playbook", pb_id, {"before": cur, "after": new}, org_id=org_id)
        return new

    def select(self, inc: Incident) -> list[PlaybookDef]:
        return [p for p in PLAYBOOKS.values() if inc.category in p.categories
                and scoring.severity_at_least(inc.severity.value, p.min_severity)
                and (inc.confidence or 0) >= p.min_confidence]

    # ------------------------------------------------------------------ run persistence
    def _save(self, run: dict) -> None:
        self.db.execute("""INSERT INTO playbook_runs (id, org_id, playbook_id, incident_id, idempotency_key, mode, state, steps,
                           started_at, finished_at, error, trigger, attempts) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                           ON CONFLICT(id) DO UPDATE SET state=excluded.state, steps=excluded.steps,
                           finished_at=excluded.finished_at, error=excluded.error, attempts=excluded.attempts""",
                        (run["id"], run["org_id"], run["playbook_id"], run["incident_id"], run["idempotency_key"], run["mode"],
                         run["state"], json.dumps(run["steps"], default=str), run["started_at"], run.get("finished_at"),
                         run.get("error"), run.get("trigger"), run.get("attempts", 1)))

    def get_run(self, run_id: str) -> dict | None:
        r = self.db.one("SELECT * FROM playbook_runs WHERE id=?", (run_id,))
        if r:
            r["steps"] = json.loads(r["steps"])
        return r

    def runs(self, org_id: int = 1, incident_id: str | None = None, limit: int = 100) -> list[dict]:
        sql, p = "SELECT * FROM playbook_runs WHERE org_id=?", [org_id]
        if incident_id:
            sql += " AND incident_id=?"; p.append(incident_id)
        rows = self.db.query(sql + " ORDER BY started_at DESC LIMIT ?", p + [limit])
        for r in rows:
            r["steps"] = json.loads(r["steps"])
        return rows

    # ------------------------------------------------------------------ evaluation entry point
    async def evaluate(self, inc: Incident, trigger: str = "incident", force_mode: str | None = None,
                       force_playbook: str | None = None, actor: str = "system") -> list[dict]:
        results = []
        candidates = [PLAYBOOKS[force_playbook]] if force_playbook else self.select(inc)
        for pb in candidates:
            cfg = self.config(pb.id, inc.org_id)
            if not cfg["enabled"] and not force_playbook:
                continue
            mode = force_mode or cfg["mode"]
            key = f"{pb.id}:{inc.id}:{inc.severity.value}" + (f":{mode}:{secrets.token_hex(3)}" if force_playbook else "")
            existing = self.db.one("SELECT id FROM playbook_runs WHERE idempotency_key=?", (key,))
            if existing:
                results.append({"run_id": existing["id"], "playbook_id": pb.id, "state": "duplicate_suppressed"})
                continue
            run = {"id": f"RUN-{_now():%Y%m%d}-{secrets.token_hex(4).upper()}", "org_id": inc.org_id, "playbook_id": pb.id,
                   "incident_id": inc.id, "idempotency_key": key, "mode": mode, "state": "running",
                   "steps": [{"name": s, "state": "pending"} for s in pb.steps], "started_at": iso(), "trigger": trigger}
            self._save(run)
            self.db.audit(actor, "playbook.started", "playbook_run", run["id"],
                          {"playbook": pb.id, "incident": inc.id, "mode": mode, "trigger": trigger}, org_id=inc.org_id)
            inc.timeline.append(TimelineEvent(step="playbook", actor="playbook", status="info",
                                              detail=f"{pb.id} '{pb.name}' started ({mode}) — run {run['id']}",
                                              data={"run_id": run["id"]}))
            self.incidents.store.upsert(inc)
            await self._advance(run, pb, cfg, inc)
            results.append({"run_id": run["id"], "playbook_id": pb.id, "state": run["state"]})
        return results

    # ------------------------------------------------------------------ step execution
    async def _with_retry(self, fn, retries: int = 2, timeout: float | None = None):
        timeout = timeout or settings.env_float("PLAYBOOK_STEP_TIMEOUT_SECONDS", 30)
        last: Exception | None = None
        for attempt in range(retries + 1):
            try:
                return await asyncio.wait_for(fn(), timeout), attempt + 1
            except Exception as exc:  # bounded retries with small backoff
                last = exc
                await asyncio.sleep(min(2.0, 0.2 * (2 ** attempt)))
        raise last  # type: ignore[misc]

    def _step(self, run: dict, name: str) -> dict:
        return next(s for s in run["steps"] if s["name"] == name)

    def _mark(self, run: dict, name: str, state: str, detail: str = "", **data) -> None:
        s = self._step(run, name)
        s.update({"state": state, "detail": detail, "finished_at": iso(), **({"data": data} if data else {})})
        s.setdefault("started_at", s["finished_at"])
        self._save(run)

    async def _advance(self, run: dict, pb: PlaybookDef, cfg: dict, inc: Incident) -> dict:
        dry = run["mode"] == "dry_run"
        for step in run["steps"]:
            if step["state"] != "pending":
                continue
            name = step["name"]
            step["started_at"] = iso()
            try:
                if name == "validate":
                    ok = bool(inc.category and inc.iocs is not None)
                    self._mark(run, name, "succeeded" if ok else "failed",
                               f"incident {inc.id}: category={inc.category}, severity={inc.severity.value}, confidence={inc.confidence}")
                    if not ok:
                        return self._finish(run, inc, "failed", "invalid incident input")
                elif name == "collect_evidence":
                    n = len(self.incidents.store.linked_event_ids(inc.id))
                    self._mark(run, name, "succeeded", f"{n} linked events, {len(inc.iocs)} indicators, hosts {', '.join(inc.hosts) or '-'}")
                elif name == "enrich":
                    ti = inc.threat_intel
                    if not ti:
                        self._mark(run, name, "skipped", "no external indicators or enrichment disabled/not configured")
                    else:
                        modes = sorted({f"{t['source']}:{t['mode']}:{t['status']}" for t in ti})
                        self._mark(run, name, "succeeded", "threat intel: " + ", ".join(modes)
                                   + (" (MOCK data — demo only)" if any(t["mode"] == "mock" for t in ti) else ""))
                elif name == "evaluate_risk":
                    self._mark(run, name, "succeeded", f"risk {inc.risk_score}/100, severity {inc.severity.value}, "
                                                        f"confidence {inc.confidence} ({inc.confidence_label})")
                elif name == "notify":
                    await self._step_notify(run, pb, inc, dry)
                elif name == "contain":
                    paused = await self._step_contain(run, pb, cfg, inc, dry)
                    if paused:
                        run["state"] = "awaiting_approval"
                        self._save(run)
                        return run
                elif name == "report":
                    if dry:
                        self._mark(run, name, "dry_run", "would generate the PDF incident report")
                    else:
                        inc = self.incidents.generate_report(self.incidents.store.get(inc.id) or inc, actor=f"playbook:{pb.id}")
                        self._mark(run, name, "succeeded", f"report {inc.report_path}")
            except Exception as exc:
                log.exception("step %s failed", name)
                self._mark(run, name, "failed", f"{type(exc).__name__}: {exc}"[:300])
        states = [s["state"] for s in run["steps"]]
        final = "dry_run_completed" if dry else "failed" if all(s == "failed" for s in states if s not in ("skipped",)) and "failed" in states \
            else "partial" if "failed" in states else "succeeded"
        return self._finish(run, self.incidents.store.get(inc.id) or inc, final)

    def _finish(self, run: dict, inc: Incident, state: str, error: str | None = None) -> dict:
        run.update({"state": state, "finished_at": iso(), "error": error})
        self._save(run)
        failed = [s["name"] for s in run["steps"] if s["state"] == "failed"]
        inc.timeline.append(TimelineEvent(step="playbook", actor="playbook",
                                          status="error" if state in ("failed", "partial") else "ok",
                                          detail=f"{run['playbook_id']} run {run['id']} finished: {state}"
                                                 + (f" (failed steps: {', '.join(failed)})" if failed else ""),
                                          data={"run_id": run["id"]}))
        self.incidents.store.upsert(inc)
        self.db.audit("system", "playbook.finished", "playbook_run", run["id"], {"state": state, "failed_steps": failed}, org_id=run["org_id"])
        return run

    async def _step_notify(self, run, pb, inc: Incident, dry: bool) -> None:
        if dry:
            self._mark(run, "notify", "dry_run", "would notify analysts via Slack/outbox")
            return
        marker = f"alert:{inc.severity.value}"
        if any(t.data.get("marker") == marker for t in inc.timeline):
            self._mark(run, "notify", "skipped", f"analysts already notified at severity {inc.severity.value} (alerting policy)")
            return

        async def send():
            r = await responders.notify_slack(responders.slack_message(inc, f"Playbook {pb.id}: {inc.title}"))
            if r["status"] != "ok":
                raise RuntimeError(r["detail"])
            return r
        try:
            r, attempts = await self._with_retry(send)
            inc.timeline.append(TimelineEvent(step="notify", actor="playbook", detail=f"[{r['mode']}] {r['detail']}",
                                              data={"marker": marker}))
            self.incidents.store.upsert(inc)
            self._mark(run, "notify", "succeeded", f"[{r['mode']}] {r['detail']}", attempts=attempts)
        except Exception as exc:
            self._mark(run, "notify", "failed", f"notification failed after retries: {exc}"[:300])

    def _target(self, pb: PlaybookDef, inc: Incident) -> str | None:
        if pb.target_role == "host":
            return inc.hosts[0] if inc.hosts else None
        if pb.target_role == "account":
            return inc.users[0] if inc.users else None
        for i in inc.iocs:
            if i.role == pb.target_role and (pb.response_action != "block_ip" or i.type == "ip"):
                return i.value
        return None

    def _new_action(self, run, inc, action, target, adapter, status, detail, expires_at=None, data=None) -> str:
        aid = f"ACT-{secrets.token_hex(5).upper()}"
        self.db.execute("INSERT INTO response_actions (id, org_id, run_id, incident_id, action, target, adapter, status, confirmed, "
                        "detail, created_at, expires_at, data) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (aid, inc.org_id, run["id"], inc.id, action, target, adapter, status, 0, detail, iso(), expires_at,
                         json.dumps(data or {})))
        return aid

    async def _step_contain(self, run, pb: PlaybookDef, cfg: dict, inc: Incident, dry: bool) -> bool:
        """Returns True when the run must pause for approval."""
        if not pb.response_action:
            self._mark(run, "contain", "skipped", "this playbook has no automated response; follow the recommendations")
            return False
        target = self._target(pb, inc)
        if not target:
            self._mark(run, "contain", "skipped", f"no {pb.target_role} indicator to act on")
            return False
        if pb.response_action == "block_ip":
            why = responders.allowlisted(target)
            if why:
                self._mark(run, "contain", "skipped", f"{target} is allowlisted ({why}); never blocked automatically")
                return False
        pol = cfg["policy"]
        ttl = int(pol["block_ttl_minutes"])
        adapter = responders.get_adapter()
        if dry:
            aid = self._new_action(run, inc, pb.response_action, target, "dry_run", "dry_run",
                                   f"DRY RUN: would {pb.response_action} {target} for {ttl} min via '{adapter.name}' adapter")
            self._mark(run, "contain", "dry_run", f"would {pb.response_action} {target} (TTL {ttl} min); "
                                                  f"{'approval required' if pol['require_approval'] else 'policy allows auto'}", action_id=aid)
            return False
        auto = (pol["auto_contain"] and pb.response_action == "block_ip" and (inc.risk_score or 0) >= pol["min_risk"]
                and (inc.confidence or 0) >= pol["min_confidence"])
        if not auto and not pol["require_approval"] and pb.response_action == "block_ip":
            auto = True   # explicit admin choice: approvals disabled for this playbook
        expires = iso(_now() + timedelta(minutes=ttl)) if pb.response_action in ("block_ip", "block_domain") else None
        if auto:
            aid = self._new_action(run, inc, pb.response_action, target, adapter.name, "executing",
                                   f"auto-containment by policy (risk {inc.risk_score} >= {pol['min_risk']}, "
                                   f"confidence {inc.confidence} >= {pol['min_confidence']})", expires)
            self.db.audit("policy", "response.auto", "response_action", aid, {"target": target, "playbook": pb.id}, org_id=inc.org_id)
            await self.execute_action(aid, actor=f"policy:{pb.id}", run=run)
            return False
        aid = self._new_action(run, inc, pb.response_action, target, adapter.name, "awaiting_approval",
                               f"{pb.response_action} {target} for {ttl} min — awaiting approval", expires)
        apid = f"APR-{secrets.token_hex(4).upper()}"
        self.db.execute("INSERT INTO approvals (id, org_id, run_id, action_id, incident_id, summary, status, requested_at, expires_at) "
                        "VALUES (?,?,?,?,?,?,?,?,?)",
                        (apid, inc.org_id, run["id"], aid, inc.id,
                         f"{pb.response_action} {target} (TTL {ttl} min) for {inc.id}: {inc.title}"[:300], "pending", iso(),
                         iso(_now() + timedelta(hours=int(pol["approval_ttl_hours"])))))
        self._mark(run, "contain", "awaiting_approval", f"approval {apid} requested: {pb.response_action} {target}",
                   action_id=aid, approval_id=apid)
        inc.timeline.append(TimelineEvent(step="approval", actor="playbook", status="info",
                                          detail=f"Approval {apid} requested to {pb.response_action} {target} (adapter: {adapter.name})"))
        self.incidents.store.upsert(inc)
        self.db.audit("playbook", "approval.requested", "approval", apid, {"action": aid, "target": target}, org_id=inc.org_id)
        return True

    # ------------------------------------------------------------------ actions
    async def execute_action(self, action_id: str, actor: str, run: dict | None = None) -> dict:
        act = self.db.one("SELECT * FROM response_actions WHERE id=?", (action_id,))
        if not act:
            raise KeyError(action_id)
        inc = self.incidents.store.get(act["incident_id"])
        if act["action"] == "block_ip" and responders.allowlisted(act["target"]):
            res = responders.AdapterResult("skipped", act["adapter"], "live", False, "target is allowlisted")
        else:
            adapter = responders.get_adapter(act["adapter"]) if act["adapter"] in ("mock", "runner", "wazuh") else responders.get_adapter()
            if act["action"] in ("block_domain", "isolate_host", "disable_account") and adapter.name != "mock":
                res = responders.AdapterResult("not_configured", adapter.name, "live", False,
                                               f"no real adapter for {act['action']} is configured; perform it manually")
            else:
                try:
                    res = await asyncio.wait_for(adapter.execute(act["action"], act["target"],
                                                                 {"reason": f"socshield {act['incident_id']}"}),
                                                 settings.env_float("RESPONSE_TIMEOUT_SECONDS", 15) + 5)
                except asyncio.TimeoutError:
                    res = responders.AdapterResult("failed", adapter.name, "live", False, "adapter timed out")
        status = {"executed": "executed", "skipped": "skipped", "not_configured": "not_configured"}.get(res.status, "failed")
        self.db.execute("UPDATE response_actions SET status=?, confirmed=?, detail=?, executed_at=?, data=? WHERE id=?",
                        (status, int(res.enforced), res.detail, iso(), json.dumps(res.data), action_id))
        self.db.audit(actor, f"response.{status}", "response_action", action_id,
                      {"action": act["action"], "target": act["target"], "adapter": res.adapter, "mode": res.mode,
                       "enforced": res.enforced}, org_id=act["org_id"])
        if inc:
            label = "ENFORCED (adapter confirmed)" if res.enforced else ("MOCK — recorded, NOT enforced" if res.mode == "mock" else "not enforced")
            inc.timeline.append(TimelineEvent(step="contain", actor=actor,
                                              status="ok" if status == "executed" else "skipped" if status in ("skipped", "not_configured") else "error",
                                              detail=f"{act['action']} {act['target']} via {res.adapter} [{res.mode}]: {status}, {label}. {res.detail}",
                                              data={"action_id": action_id, **res.data}))
            if res.enforced:
                for i in inc.iocs:
                    if i.value == act["target"]:
                        i.blocked = True
                if not inc.status.is_closed and inc.status != Status.contained:
                    inc.status, inc.contained_at = Status.contained, inc.contained_at or utcnow()
            elif status == "failed":
                await responders.notify_slack(responders.slack_message(inc, f":warning: Containment FAILED for {inc.id}: {res.detail}"[:150]))
            self.incidents.store.upsert(inc)
        if run:
            self._mark(run, "contain", "succeeded" if status == "executed" else "skipped" if status in ("skipped", "not_configured") else "failed",
                       f"{act['action']} {act['target']}: {status}; enforced={res.enforced}; {res.detail}", action_id=action_id)
        return {"action_id": action_id, "status": status, **res.dict()}

    async def decide(self, approval_id: str, approve: bool, actor: str, reason: str | None = None, org_id: int = 1) -> dict:
        ap = self.db.one("SELECT * FROM approvals WHERE id=? AND org_id=?", (approval_id, org_id))
        if not ap:
            raise KeyError(approval_id)
        if ap["status"] != "pending":
            raise ValueError(f"approval already {ap['status']}")
        if datetime.fromisoformat(ap["expires_at"]) < _now():
            await self.expire_due()
            raise ValueError("approval expired")
        self.db.execute("UPDATE approvals SET status=?, decided_by=?, decided_at=?, reason=? WHERE id=?",
                        ("approved" if approve else "rejected", actor, iso(), reason, approval_id))
        self.db.audit(actor, "approval.approved" if approve else "approval.rejected", "approval", approval_id,
                      {"reason": reason, "action": ap["action_id"]}, org_id=org_id)
        run = self.get_run(ap["run_id"])
        inc = self.incidents.store.get(ap["incident_id"])
        pb = PLAYBOOKS[run["playbook_id"]]
        if approve:
            await self.execute_action(ap["action_id"], actor=actor, run=run)
        else:
            self.db.execute("UPDATE response_actions SET status='rejected', detail=? WHERE id=?",
                            (f"rejected by {actor}: {reason or ''}", ap["action_id"]))
            self._mark(run, "contain", "skipped", f"rejected by {actor}: {reason or 'no reason'}")
            if inc:
                inc.timeline.append(TimelineEvent(step="approval", actor=actor, status="info",
                                                  detail=f"Approval {approval_id} rejected: {reason or 'no reason'}"))
                self.incidents.store.upsert(inc)
        run["state"] = "running"
        inc = self.incidents.store.get(ap["incident_id"]) or inc
        await self._advance(run, pb, self.config(pb.id, run["org_id"]), inc)
        if not approve:
            run["state"] = "rejected"
            self._save(run)
        return self.get_run(run["id"])

    async def rollback(self, action_id: str, actor: str, reason: str = "manual rollback") -> dict:
        act = self.db.one("SELECT * FROM response_actions WHERE id=?", (action_id,))
        if not act:
            raise KeyError(action_id)
        if act["status"] != "executed" or act["rolled_back_at"]:
            raise ValueError(f"action is {act['status']}{' (already rolled back)' if act['rolled_back_at'] else ''}")
        res = await responders.get_adapter(act["adapter"]).rollback(act["action"], act["target"])
        ok = res.status == "executed"
        self.db.execute("UPDATE response_actions SET status=?, rolled_back_at=?, detail=? WHERE id=?",
                        ("rolled_back" if ok else act["status"], iso() if ok else None,
                         f"{act['detail']} | rollback: {res.detail}", action_id))
        self.db.audit(actor, "response.rollback", "response_action", action_id, {"ok": ok, "reason": reason, "detail": res.detail},
                      org_id=act["org_id"])
        inc = self.incidents.store.get(act["incident_id"])
        if inc:
            if ok:
                for i in inc.iocs:
                    if i.value == act["target"]:
                        i.blocked = False
            inc.timeline.append(TimelineEvent(step="rollback", actor=actor, status="ok" if ok else "error",
                                              detail=f"{act['action']} {act['target']} rolled back ({reason}): {res.detail}"))
            self.incidents.store.upsert(inc)
        return {"ok": ok, "detail": res.detail}

    async def verify(self, action_id: str) -> dict:
        act = self.db.one("SELECT * FROM response_actions WHERE id=?", (action_id,))
        if not act:
            raise KeyError(action_id)
        if act["status"] != "executed":
            return {"effective": False, "detail": f"action is {act['status']}"}
        return await responders.get_adapter(act["adapter"]).verify(act["action"], act["target"])

    async def expire_due(self) -> dict:
        now = iso()
        expired_actions = 0
        for a in self.db.query("SELECT id FROM response_actions WHERE status='executed' AND rolled_back_at IS NULL "
                               "AND expires_at IS NOT NULL AND expires_at < ?", (now,)):
            try:
                await self.rollback(a["id"], actor="system:expiry", reason="TTL expired")
                self.db.execute("UPDATE response_actions SET status='expired' WHERE id=? AND status='rolled_back'", (a["id"],))
                expired_actions += 1
            except Exception as exc:
                log.warning("expiry rollback failed for %s: %s", a["id"], exc)
        expired_approvals = 0
        for ap in self.db.query("SELECT * FROM approvals WHERE status='pending' AND expires_at < ?", (now,)):
            self.db.execute("UPDATE approvals SET status='expired', decided_at=? WHERE id=?", (now, ap["id"]))
            self.db.execute("UPDATE response_actions SET status='expired' WHERE id=?", (ap["action_id"],))
            run = self.get_run(ap["run_id"])
            if run:
                self._mark(run, "contain", "skipped", "approval expired")
                run["state"] = "expired"
                run["finished_at"] = now
                self._save(run)
            self.db.audit("system:expiry", "approval.expired", "approval", ap["id"], {}, org_id=ap["org_id"])
            expired_approvals += 1
        return {"expired_actions": expired_actions, "expired_approvals": expired_approvals}

    def active_blocks(self, org_id: int = 1) -> list[dict]:
        return self.db.query("SELECT * FROM response_actions WHERE org_id=? AND action='block_ip' AND status='executed' "
                             "AND rolled_back_at IS NULL", (org_id,))

    async def retry_run(self, run_id: str, actor: str) -> dict:
        run = self.get_run(run_id)
        if not run or run["state"] not in ("failed", "partial"):
            raise ValueError("only failed or partial runs can be retried")
        for s in run["steps"]:
            if s["state"] == "failed":
                s["state"] = "pending"
        run["attempts"] = run.get("attempts", 1) + 1
        if run["attempts"] > settings.env_int("PLAYBOOK_MAX_RETRIES", 3) + 1:
            raise ValueError("retry limit reached")
        run["state"] = "running"
        self._save(run)
        self.db.audit(actor, "playbook.retry", "playbook_run", run_id, {"attempt": run["attempts"]}, org_id=run["org_id"])
        inc = self.incidents.store.get(run["incident_id"])
        pb = PLAYBOOKS[run["playbook_id"]]
        await self._advance(run, pb, self.config(pb.id, run["org_id"]), inc)
        return self.get_run(run_id)

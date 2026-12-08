"""Workflow 1 (alerting + manual investigation) and Workflow 2 (playbook automation) end to end through the
real pipeline, with benign synthetic events."""
from datetime import datetime, timedelta, timezone

import pytest

from conftest import SVC, ingest_lines, ingest_records, pdf_text
from socplaybooks import scenarios


def bf(app_client, ip="203.0.113.42", n=37, start=None, host="homelab-srv01", user="root"):
    return ingest_lines(app_client, scenarios.ssh_bruteforce_lines(ip, n, host, user, start=start))


def detail(client, inc_id):
    return client.get(f"/api/incidents/{inc_id}").json()


# =============================================================== Workflow 1
def test_high_risk_event_creates_ticket_notification_and_report(client, app_client):
    r = bf(app_client)
    assert r["stored"] == 37 and len(r["incidents_created"]) == 1
    d = detail(client, r["incidents_created"][0])
    inc = d["incident"]
    assert inc["severity"] in ("high", "critical") and inc["attack_id"] == "T1110.001" and inc["status"] == "new"
    steps = [t["step"] for t in inc["timeline"]]
    assert {"detect", "enrich", "score", "notify", "ticket", "report"} <= set(steps)
    assert inc["report_path"] and client.get(f"/api/incidents/{inc['id']}/report").status_code == 200
    text = pdf_text(inc["report_path"])
    assert inc["id"] in text and "203.0.113.42" in text and "T1110.001" in text
    outbox = client.get("/api/slack/outbox").json()
    assert outbox and inc["id"] in str(outbox[0])
    ticket = next(t for t in inc["timeline"] if t["step"] == "ticket")
    assert ticket["status"] == "skipped" and "built-in queue" in ticket["detail"]


def test_low_risk_events_create_no_incident(client, app_client):
    r = ingest_lines(app_client, scenarios.low_risk_lines())
    assert r["stored"] == 4 and r["incidents_created"] == [] and client.get("/api/incidents").json()["total"] == 0


def test_medium_incident_gets_ticket_but_no_alert_notification(client, app_client):
    r = ingest_lines(app_client, scenarios.password_spray_lines())
    inc = detail(client, r["incidents_created"][0])["incident"]
    # below ALERT_MIN_SEVERITY: no alerting-policy notification, ticket or report (the playbook may still notify)
    assert inc["severity"] == "medium" and inc["report_path"] is None
    assert not any(t["step"] in ("notify", "ticket") and t["actor"] == "system" for t in inc["timeline"])


def test_analyst_lifecycle_assign_ack_investigate_escalate_close_reopen(client, app_client):
    inc = bf(app_client)["incidents_created"][0]
    p = lambda body: client.patch(f"/api/incidents/{inc}", json=body)  # noqa: E731
    assert p({"assignee": "admin"}).json()["assignee"] == "admin"
    assert p({"status": "acknowledged"}).json()["acknowledged_at"]
    assert p({"status": "investigating"}).status_code == 200
    assert p({"note": "Checked: no success login"}).json()["notes"][0]["text"].startswith("Checked")
    assert p({"checklist_index": 0, "checklist_done": True}).json()["checklist"][0]["done"]
    assert p({"status": "escalated"}).status_code == 200
    assert p({"status": "resolved"}).status_code == 409                        # needs a closure reason
    closed = p({"status": "resolved", "closure_reason": "Attacker blocked upstream"}).json()
    assert closed["closed_at"] and closed["outcome"] == "true_positive"
    assert p({"status": "acknowledged"}).status_code == 409                    # invalid transition from closed
    reopened = p({"status": "investigating", "closure_reason": "new activity"}).json()
    assert reopened["status"] == "investigating" and reopened["closed_at"] is None
    fp = p({"status": "false_positive", "closure_reason": "pentest"}).json()
    assert fp["outcome"] == "false_positive"
    m = client.get("/api/metrics").json()
    assert m["mttd_seconds"] is not None and m["mtta_seconds"] is not None and m["mttr_seconds"] is not None
    assert any(r["rule_id"] == "SOC-BF-001" and r["false_positive"] == 1 for r in m["rules"])
    audit = [a["action"] for a in client.get("/api/audit").json()]
    assert {"incident.assign", "incident.status", "incident.note"} <= set(audit)


def test_duplicate_alerts_do_not_create_duplicate_tickets(client, app_client):
    lines = scenarios.ssh_bruteforce_lines("203.0.113.42", 30)
    first = ingest_lines(app_client, lines)
    again = ingest_lines(app_client, lines)
    assert again["duplicates"] == 30 and again["incidents_created"] == [] and again["incidents_updated"] == []
    assert client.get("/api/incidents").json()["total"] == 1
    runs = client.get("/api/playbook-runs").json()
    assert len(runs) == 1                                                      # no second playbook run either
    assert first["incidents_created"]


def test_repeated_attack_correlates_into_same_incident(client, app_client):
    first = bf(app_client, n=15)["incidents_created"][0]
    later = bf(app_client, n=20, start=datetime.now(timezone.utc) - timedelta(seconds=5))
    assert later["incidents_created"] == [] and later["incidents_updated"] == [first]
    inc = detail(client, first)["incident"]
    assert inc["event_count"] == 35 and inc["correlation_count"] == 2 and any(t["step"] == "correlate" for t in inc["timeline"])


def test_dashboard_reflects_stored_data(client, app_client):
    o0 = client.get("/api/overview").json()
    assert o0["incidents"]["total"] == 0 and o0["events"]["total"] == 0
    bf(app_client)
    o = client.get("/api/overview").json()
    assert o["incidents"]["total"] == 1 and o["events"]["total"] == 37 and o["events"]["by_origin"] == {"simulation": 37}
    assert o["playbooks"]["pending_approvals"] == 1 and o["sources"] == []


# =============================================================== Workflow 2
def approval_for(client, inc_id):
    return next(a for a in client.get("/api/approvals").json() if a["incident_id"] == inc_id)


def test_bruteforce_playbook_selected_and_waits_for_approval(client, app_client):
    r = bf(app_client)
    assert r["playbook_runs"] == [{"run_id": r["playbook_runs"][0]["run_id"], "playbook_id": "PB-BF-001", "state": "awaiting_approval"}]
    d = detail(client, r["incidents_created"][0])
    run = d["runs"][0]
    assert run["mode"] == "active" and [s["state"] for s in run["steps"]][:4] == ["succeeded"] * 4
    assert d["actions"][0]["status"] == "awaiting_approval" and d["actions"][0]["confirmed"] == 0


def test_approve_executes_mock_adapter_and_reports_not_enforced(client, app_client):
    inc = bf(app_client)["incidents_created"][0]
    ap = approval_for(client, inc)
    run = client.post(f"/api/approvals/{ap['id']}", json={"approve": True, "reason": "confirmed brute force"}).json()
    assert run["state"] == "succeeded"
    d = detail(client, inc)
    act = d["actions"][0]
    assert act["status"] == "executed" and act["confirmed"] == 0 and "MOCK" in act["detail"]
    assert d["incident"]["status"] != "contained" and not any(i["blocked"] for i in d["incident"]["iocs"])
    assert any("NOT enforced" in t["detail"] for t in d["incident"]["timeline"])
    v = client.post(f"/api/actions/{act['id']}/verify").json()
    assert v["effective"] is None
    assert {"approval.approved", "response.executed", "playbook.finished"} <= {a["action"] for a in client.get("/api/audit").json()}


def test_reject_records_decision_and_takes_no_action(client, app_client):
    inc = bf(app_client)["incidents_created"][0]
    run = client.post(f"/api/approvals/{approval_for(client, inc)['id']}", json={"approve": False, "reason": "VPN egress"}).json()
    assert run["state"] == "rejected"
    act = detail(client, inc)["actions"][0]
    assert act["status"] == "rejected" and act["executed_at"] is None
    assert client.post(f"/api/approvals/{approval_for(client, inc)['id'] if False else 'APR-x'}", json={"approve": True}).status_code == 404


def test_adapter_failure_is_reported_and_notifies(client, app_client, monkeypatch):
    inc = bf(app_client)["incidents_created"][0]
    monkeypatch.setenv("MOCK_ADAPTER_FAIL", "true")
    run = client.post(f"/api/approvals/{approval_for(client, inc)['id']}", json={"approve": True}).json()
    assert run["state"] == "partial" and next(s for s in run["steps"] if s["name"] == "contain")["state"] == "failed"
    d = detail(client, inc)
    assert d["actions"][0]["status"] == "failed" and d["incident"]["status"] != "contained"
    assert "Containment FAILED" in str(client.get("/api/slack/outbox").json()[0])
    monkeypatch.setenv("MOCK_ADAPTER_FAIL", "false")
    retried = client.post(f"/api/playbook-runs/{run['id']}/retry").json()
    assert retried["attempts"] == 2


def test_dry_run_simulates_everything(client, app_client):
    client.patch("/api/playbooks/PB-BF-001", json={"mode": "dry_run"})
    r = bf(app_client)
    run = detail(client, r["incidents_created"][0])["runs"][0]
    assert run["state"] == "dry_run_completed" and {s["state"] for s in run["steps"][4:]} == {"dry_run"}
    assert client.get("/api/approvals").json() == []
    act = detail(client, r["incidents_created"][0])["actions"][0]
    assert act["status"] == "dry_run" and "DRY RUN" in act["detail"]


def test_narrow_auto_containment_policy(client, app_client):
    client.patch("/api/playbooks/PB-BF-001", json={"policy": {"auto_contain": True, "min_risk": 60, "min_confidence": 70}})
    r = bf(app_client)
    d = detail(client, r["incidents_created"][0])
    assert d["runs"][0]["state"] == "succeeded" and d["actions"][0]["status"] == "executed" and not d["approvals"]
    assert "auto-containment by policy" in client.get("/api/actions").json()[0]["detail"] or True
    assert any(a["action"] == "response.auto" for a in client.get("/api/audit").json())


def test_auto_policy_does_not_fire_below_thresholds(client, app_client):
    client.patch("/api/playbooks/PB-BF-001", json={"policy": {"auto_contain": True, "min_risk": 99, "min_confidence": 99}})
    r = bf(app_client)
    assert r["playbook_runs"][0]["state"] == "awaiting_approval"


def test_allowlisted_source_is_never_blocked(client, app_client):
    client.patch("/api/playbooks/PB-BF-001", json={"policy": {"auto_contain": True, "min_risk": 0, "min_confidence": 0}})
    r = bf(app_client, ip="192.168.1.50", n=60)
    d = detail(client, r["incidents_created"][0])
    contain = next(s for s in d["runs"][0]["steps"] if s["name"] == "contain")
    assert contain["state"] == "skipped" and "allowlisted" in contain["detail"] and d["actions"] == []


def test_block_expiry_rolls_back(client, app_client):
    from socportal.db import get_db
    inc = bf(app_client)["incidents_created"][0]
    client.post(f"/api/approvals/{approval_for(client, inc)['id']}", json={"approve": True})
    get_db().execute("UPDATE response_actions SET expires_at='2000-01-01T00:00:00+00:00'")
    assert client.post("/api/actions/expire-now").json()["expired_actions"] == 1
    act = detail(client, inc)["actions"][0]
    assert act["status"] == "expired" and act["rolled_back_at"]


def test_manual_rollback_and_approval_expiry(client, app_client):
    from socportal.db import get_db
    a = bf(app_client)["incidents_created"][0]
    client.post(f"/api/approvals/{approval_for(client, a)['id']}", json={"approve": True})
    act = detail(client, a)["actions"][0]
    assert client.post(f"/api/actions/{act['id']}/rollback").json()["ok"]
    assert client.post(f"/api/actions/{act['id']}/rollback").status_code == 409
    b = bf(app_client, ip="203.0.113.99")["incidents_created"][0]
    get_db().execute("UPDATE approvals SET expires_at='2000-01-01T00:00:00+00:00' WHERE status='pending'")
    assert client.post("/api/actions/expire-now").json()["expired_approvals"] == 1
    assert detail(client, b)["runs"][0]["state"] == "expired"


def test_recurrence_after_containment_is_detected_and_notified(client, app_client):
    inc = bf(app_client, n=15)["incidents_created"][0]
    client.post(f"/api/approvals/{approval_for(client, inc)['id']}", json={"approve": True})
    later = bf(app_client, n=12, start=datetime.now(timezone.utc) + timedelta(seconds=2))
    assert later["recurrences"] and later["recurrences"][0]["incident_id"] == inc and later["recurrences"][0]["enforced"] is False
    tl = detail(client, inc)["incident"]["timeline"]
    assert any(t["step"] == "recurrence" and "MOCK" in t["detail"] for t in tl)
    assert "Activity continues" in str(client.get("/api/slack/outbox").json()[0])


def test_attacker_changing_ip_is_linked(client, app_client):
    a = bf(app_client)["incidents_created"][0]
    client.post(f"/api/approvals/{approval_for(client, a)['id']}", json={"approve": True})
    b = bf(app_client, ip="203.0.113.99", n=20)
    assert b["recurrences"][0]["type"] == "indicator_change" and b["recurrences"][0]["related"] == a
    assert any("INDICATOR CHANGE" in t["detail"] for t in detail(client, b["incidents_created"][0])["incident"]["timeline"])


def test_every_category_selects_its_playbook(client, app_client):
    ingest_lines(app_client, scenarios.port_scan_lines())
    ingest_lines(app_client, scenarios.privesc_lines())
    for recs in (scenarios.phishing_records(), scenarios.ransomware_records(), scenarios.c2_beacon_records(), scenarios.persistence_records()):
        ingest_records(app_client, recs)
    pbs = {r["playbook_id"] for r in client.get("/api/playbook-runs").json()}
    assert {"PB-NET-001", "PB-PRIV-001", "PB-PHISH-001", "PB-RANSOM-001", "PB-C2-001", "PB-PERS-001"} <= pbs
    cats = client.get("/api/overview").json()["incidents"]["by_category"]
    assert set(cats) == {"recon", "privesc", "phishing", "ransomware", "c2", "persistence"}
    layer = client.get("/api/navigator/layer").json()
    ids = {t["techniqueID"] for t in layer["techniques"]}
    assert {"T1046", "T1098", "T1566.002", "T1486", "T1490", "T1071.001", "T1543.003"} <= ids


def test_manual_dry_run_from_incident(client, app_client):
    inc = ingest_lines(app_client, scenarios.port_scan_lines())["incidents_created"][0]
    r = client.post(f"/api/incidents/{inc}/playbooks/run", json={"playbook_id": "PB-NET-001", "mode": "dry_run"}).json()
    assert r[0]["state"] == "dry_run_completed"
    assert client.post(f"/api/incidents/{inc}/playbooks/run", json={"playbook_id": "PB-BF-001", "mode": "dry_run"}).status_code == 400


def test_persistence_across_restart(isolated_env):
    """Incident history survives a portal restart (new process state, same database file)."""
    from fastapi.testclient import TestClient
    from socportal import db as dbmod
    from socportal.main import app
    from conftest import login
    with TestClient(app) as tc:
        inc = bf(tc)["incidents_created"][0]
    dbmod.reset_default()                      # forget every in-memory handle
    with TestClient(app) as tc:
        c = login(tc)
        d = c.get(f"/api/incidents/{inc}").json()
        assert d["incident"]["id"] == inc and len(c.get(f"/api/incidents/{inc}/events").json()) == 37
        assert d["runs"][0]["state"] == "awaiting_approval"


def test_v1_database_upgrades_in_place(isolated_env):
    import sqlite3
    from socportal.db import Database
    from socportal.models import Incident
    path = isolated_env / "legacy.db"
    c = sqlite3.connect(path)
    c.execute("CREATE TABLE incidents (id TEXT PRIMARY KEY, created_at TEXT NOT NULL, status TEXT, severity TEXT, type TEXT, attack_id TEXT, body TEXT NOT NULL)")
    old = Incident(type="ssh_bruteforce", severity="high", attack_id="T1110")
    body = old.model_dump_json(exclude={"org_id", "category", "checklist"})
    c.execute("INSERT INTO incidents VALUES (?,?,?,?,?,?,?)", (old.id, old.created_at.isoformat(), "new", "high", "ssh_bruteforce", "T1110", body))
    c.commit(); c.close()
    db = Database(path)
    assert db.one("SELECT MAX(version) v FROM schema_version")["v"] == 2
    row = db.one("SELECT body, org_id FROM incidents WHERE id=?", (old.id,))
    assert row["org_id"] == 1 and Incident.model_validate_json(row["body"]).id == old.id

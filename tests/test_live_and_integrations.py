"""Mode A live ingestion (tokens, heartbeats, health), Wazuh intake, threat-intel adapters, response adapters."""
import json
import os
import stat
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from socplaybooks import scenarios


def enroll(client, name="web01", kind="agent", os_="linux"):
    r = client.post("/api/sources", json={"name": name, "os": os_, "kind": kind, "criticality": "high"})
    assert r.status_code == 201
    return r.json()


def test_source_not_connected_until_heartbeat(client, app_client):
    s = enroll(client)
    assert client.get("/api/sources").json()[0]["status"] == "not_connected"
    hb = app_client.post("/api/ingest/heartbeat", json={"hostname": "web01", "os": "Linux 6.8", "agent_version": "1.0.0",
                                                         "log_sources": [{"name": "/var/log/auth.log", "ok": True}]},
                         headers={"Authorization": f"Bearer {s['token']}"})
    assert hb.status_code == 200
    src = client.get("/api/sources").json()[0]
    assert src["status"] == "connected" and src["agent_version"] == "1.0.0"


def test_stale_source(client, app_client):
    from socportal.db import get_db
    s = enroll(client)
    get_db().execute("UPDATE sources SET last_heartbeat=?", ((datetime.now(timezone.utc) - timedelta(hours=1)).isoformat(),))
    assert client.get("/api/sources").json()[0]["status"] == "stale"


def test_live_events_create_incident_tagged_live(client, app_client):
    s = enroll(client)
    lines = scenarios.ssh_bruteforce_lines("203.0.113.42", 20, host="web01")
    r = app_client.post("/api/ingest/events", json={"lines": lines}, headers={"Authorization": f"Bearer {s['token']}"}).json()
    assert r["stored"] == 20 and r["incidents_created"]
    inc = client.get(f"/api/incidents/{r['incidents_created'][0]}").json()["incident"]
    assert inc["origin"] == "live" and s["id"] in inc["source_ids"]
    assert inc["evidence"]["asset_criticality"] == "high"           # from the enrolled source's criticality
    src = client.get("/api/sources").json()[0]
    assert src["events_received"] == 20 and src["events_processed"] == 20


def test_live_ingest_rejects_bad_or_disabled_tokens(client, app_client):
    s = enroll(client)
    assert app_client.post("/api/ingest/events", json={"lines": ["x"]}).status_code == 401
    assert app_client.post("/api/ingest/events", json={"lines": ["x"]}, headers={"Authorization": "Bearer nope"}).status_code == 401
    client.patch(f"/api/sources/{s['id']}", json={"enabled": False})
    assert app_client.post("/api/ingest/events", json={"lines": ["x"]}, headers={"Authorization": f"Bearer {s['token']}"}).status_code == 403
    client.patch(f"/api/sources/{s['id']}", json={"enabled": True})
    new = client.post(f"/api/sources/{s['id']}/rotate").json()["token"]
    assert app_client.post("/api/ingest/events", json={"lines": []}, headers={"Authorization": f"Bearer {s['token']}"}).status_code == 401
    assert app_client.post("/api/ingest/events", json={"lines": []}, headers={"Authorization": f"Bearer {new}"}).status_code == 200


def test_live_parse_errors_are_counted_and_visible(client, app_client):
    s = enroll(client)
    app_client.post("/api/ingest/events", json={"lines": ["not a log line", "also garbage"], "format": "linux_syslog"},
                    headers={"Authorization": f"Bearer {s['token']}"})
    assert client.get("/api/sources").json()[0]["errors"] == 2
    assert len(client.get("/api/ingest-errors").json()) == 2


def test_windows_records_via_live_endpoint(client, app_client):
    s = enroll(client, "FS01", os_="windows")
    recs = [{"EventID": 4625, "TimeCreated": (datetime.now(timezone.utc) - timedelta(seconds=30 - i)).isoformat(), "Computer": "FS01",
             "EventData": {"TargetUserName": "Administrator", "IpAddress": "198.51.100.61"}} for i in range(12)]
    r = app_client.post("/api/ingest/events", json={"records": recs, "format": "windows_json"},
                        headers={"Authorization": f"Bearer {s['token']}"}).json()
    assert r["stored"] == 12 and r["incidents_created"]


def test_wazuh_integration_with_query_token(client, app_client):
    s = enroll(client, "wazuh-mgr", kind="wazuh")
    lines = scenarios.ssh_bruteforce_lines("203.0.113.77", 15, host="bastion")
    alert = scenarios.wazuh_alert_from_lines(lines, "203.0.113.77", "bastion", "root")
    r = app_client.post(f"/api/ingest/wazuh?token={s['token']}", json={"all_fields": alert}).json()
    assert r["stored"] == 15 and r["incidents_created"]


def test_agent_tails_file_and_ships_to_server(tmp_path, monkeypatch):
    """The collector agent against a stub transport: reads only new lines, commits position after success,
    retries after failure without losing lines."""
    import importlib.util
    from conftest import ROOT
    spec = importlib.util.spec_from_file_location("agent", ROOT / "scripts" / "collector" / "socshield_agent.py")
    agent = importlib.util.module_from_spec(spec); spec.loader.exec_module(agent)
    log = tmp_path / "auth.log"
    log.write_text("old line\n", encoding="utf-8")
    sent, fail = [], {"on": False}

    def fake_post(server, path, token, body, timeout=15):
        if path == "/api/ingest/events":
            if fail["on"]:
                raise OSError("connection refused")
            sent.append(body["lines"])
        return {"stored": len(body.get("lines", []))}
    monkeypatch.setattr(agent, "post", fake_post)
    args = ["--server", "http://x", "--token", "t", "--file", str(log), "--state", str(tmp_path / "st.json"), "--once"]
    assert agent.main(args) == 0 and sent == []                        # existing content skipped by default
    with log.open("a", encoding="utf-8") as f:
        f.write("new 1\nnew 2\n")
    fail["on"] = True
    agent.main(args)
    fail["on"] = False
    agent.main(args)
    assert sent == [["new 1", "new 2"]]                                # delivered once, after the outage
    agent.main(args)
    assert len(sent) == 1


def test_agent_windows_xml_conversion():
    import importlib.util
    from conftest import ROOT
    spec = importlib.util.spec_from_file_location("agent", ROOT / "scripts" / "collector" / "socshield_agent.py")
    agent = importlib.util.module_from_spec(spec); spec.loader.exec_module(agent)
    xml = ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing"/>'
           '<EventID>4625</EventID><TimeCreated SystemTime="2026-10-28T10:00:00.1234567Z"/><EventRecordID>991</EventRecordID>'
           '<Channel>Security</Channel><Computer>WS1</Computer></System><EventData><Data Name="TargetUserName">bob</Data>'
           '<Data Name="IpAddress">203.0.113.5</Data></EventData></Event>')
    d = agent.winevent_xml_to_dict(agent.split_events(xml * 2)[0])
    assert d["EventID"] == 4625 and d["EventData"]["TargetUserName"] == "bob" and d["RecordId"] == 991
    from socportal.parsers import parse_windows_event
    assert parse_windows_event(d).action == "logon_failure"


# ---------------------------------------------------------------- threat intel
async def test_ti_modes_mock_auto_unconfigured(monkeypatch):
    from riskengine.enrichment import enrich, source_modes
    monkeypatch.setenv("ENRICHMENT_MODE", "auto")
    assert set(source_modes().values()) == {"unconfigured"}
    res = await enrich({"type": "ip", "value": "8.8.8.8"})
    assert {r.status for r in res} == {"skipped"} and all("not configured" in r.summary for r in res)
    monkeypatch.setenv("ENRICHMENT_MODE", "mock")
    res = await enrich({"type": "ip", "value": "203.0.113.42"})
    assert {r.mode for r in res} == {"mock"}


async def test_ti_live_timeout_quota_and_private_ip(monkeypatch):
    from riskengine.enrichment import pipeline
    from riskengine.enrichment.sources import AbuseIPDB
    from riskengine.settings import EnrichmentSettings
    monkeypatch.setenv("ENRICHMENT_MODE", "live")
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "k")
    pipeline._CACHE.clear()
    from riskengine.contract import IOC

    def handler_quota(request):
        return httpx.Response(429, json={"errors": [{"detail": "quota"}]})

    def handler_timeout(request):
        raise httpx.ReadTimeout("slow", request=request)
    for handler, expect in ((handler_quota, "rate limited"), (handler_timeout, "timed out")):
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            r = await AbuseIPDB(EnrichmentSettings()).run(IOC(type="ip", value="8.8.8.8"), c)
        assert r.status == "error" and expect in r.summary
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda req: pytest.fail("must not call provider"))) as c:
        r = await AbuseIPDB(EnrichmentSettings()).run(IOC(type="ip", value="192.168.1.10"), c)
    assert r.status == "skipped" and "not sent" in r.summary


async def test_ti_live_success_is_cached(monkeypatch):
    from riskengine.contract import IOC
    from riskengine.enrichment import pipeline
    from riskengine.enrichment.sources import AbuseIPDB
    from riskengine.settings import EnrichmentSettings
    monkeypatch.setenv("ENRICHMENT_MODE", "live")
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "k")
    pipeline._CACHE.clear()
    calls = []

    def ok(request):
        calls.append(1)
        return httpx.Response(200, json={"data": {"abuseConfidenceScore": 88, "totalReports": 5, "countryCode": "NL"}})
    async with httpx.AsyncClient(transport=httpx.MockTransport(ok)) as c:
        a = await pipeline._cached_run(AbuseIPDB(EnrichmentSettings()), IOC(type="ip", value="8.8.4.4"), c)
        b = await pipeline._cached_run(AbuseIPDB(EnrichmentSettings()), IOC(type="ip", value="8.8.4.4"), c)
    assert a.score_hint == 88 and b.data.get("cached") and len(calls) == 1


def test_ti_off_means_no_enrichment(client, app_client, monkeypatch):
    monkeypatch.setenv("ENRICHMENT_MODE", "off")
    from conftest import ingest_lines
    inc = ingest_lines(app_client, scenarios.ssh_bruteforce_lines("203.0.113.42", 20))["incidents_created"][0]
    assert client.get(f"/api/incidents/{inc}").json()["incident"]["threat_intel"] == []


# ---------------------------------------------------------------- response adapters
@pytest.fixture
def fake_iptables(tmp_path, monkeypatch):
    """A fake iptables on PATH that keeps rules in a file — exercises the real live-mode code path safely."""
    bindir = tmp_path / "bin"; bindir.mkdir()
    rules = tmp_path / "rules.txt"; rules.write_text("", encoding="utf-8")
    script = bindir / "iptables"
    script.write_text(f"""#!/usr/bin/env python3
import sys
p = {str(rules)!r}
rules = open(p, encoding="utf-8").read().splitlines()
args = sys.argv[1:]
if "--comment" in args:
    i = args.index("-m"); del args[i:i + 4]          # drop "-m comment --comment <text>"
op, rest = args[0], args[1:]
if op == "-I" and len(rest) > 1 and rest[1] == "1":
    del rest[1]
key = " ".join(rest)
if op == "-N": sys.exit(0)
if op == "-C": sys.exit(0 if key in rules else 1)
if op in ("-A", "-I"): rules.append(key)
if op == "-D":
    if key not in rules: sys.exit(1)
    rules.remove(key)
open(p, "w", encoding="utf-8").write("\\n".join(rules))
""", encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("IPTABLES_MODE", "live")
    return rules


def test_firewall_live_block_verify_unblock(fake_iptables):
    from socplaybooks.actions import firewall
    b = firewall.block_ip("203.0.113.42", "test")
    assert b["status"] == "ok" and b["mode"] == "live"
    assert firewall.verify_block("203.0.113.42")["effective"] is True
    assert firewall.block_ip("203.0.113.42", "again")["detail"].endswith("already dropped in SOCSHIELD-BLOCK")
    assert firewall.unblock_ip("203.0.113.42")["status"] == "ok"
    assert firewall.verify_block("203.0.113.42")["effective"] is False


def test_runner_adapter_confirmed_enforcement_marks_contained(client, app_client, fake_iptables, monkeypatch):
    """RESPONSE_ADAPTER=runner + IPTABLES_MODE=live: only an adapter-confirmed block sets blocked/contained."""
    from fastapi.testclient import TestClient
    from socplaybooks.runner import app as runner_app
    from socportal import responders
    runner = TestClient(runner_app)

    async def post(self, path, body):
        r = runner.post(path, json=body, headers={"X-SOCShield-Token": os.environ["WEBHOOK_SHARED_SECRET"]})
        r.raise_for_status()
        return r.json()
    monkeypatch.setattr(responders.RunnerAdapter, "_post", post)
    monkeypatch.setattr(responders.RunnerAdapter, "_url", lambda self: "http://runner")
    monkeypatch.setenv("RESPONSE_ADAPTER", "runner")
    from conftest import ingest_lines
    inc = ingest_lines(app_client, scenarios.ssh_bruteforce_lines("203.0.113.42", 37))["incidents_created"][0]
    ap = client.get("/api/approvals").json()[0]
    client.post(f"/api/approvals/{ap['id']}", json={"approve": True})
    d = client.get(f"/api/incidents/{inc}").json()
    assert d["actions"][0]["confirmed"] == 1 and d["incident"]["status"] == "contained"
    assert any(i["blocked"] for i in d["incident"]["iocs"])
    assert client.post(f"/api/actions/{d['actions'][0]['id']}/verify").json()["effective"] is True
    assert client.post(f"/api/actions/{d['actions'][0]['id']}/rollback").json()["ok"]
    assert "203.0.113.42" not in fake_iptables.read_text(encoding="utf-8")


def test_runner_adapter_unreachable_is_a_failure_not_success(client, app_client, monkeypatch):
    monkeypatch.setenv("RESPONSE_ADAPTER", "runner")
    monkeypatch.setenv("PLAYBOOK_RUNNER_URL", "http://127.0.0.1:9")      # nothing listens there
    from conftest import ingest_lines
    inc = ingest_lines(app_client, scenarios.ssh_bruteforce_lines("203.0.113.42", 37))["incidents_created"][0]
    run = client.post(f"/api/approvals/{client.get('/api/approvals').json()[0]['id']}", json={"approve": True}).json()
    assert run["state"] == "partial"
    act = client.get(f"/api/incidents/{inc}").json()["actions"][0]
    assert act["status"] == "failed" and act["confirmed"] == 0


def test_wazuh_adapter_not_configured_by_default():
    import asyncio
    from socportal.responders import WazuhActiveResponseAdapter
    r = asyncio.run(WazuhActiveResponseAdapter().execute("block_ip", "203.0.113.1", {}))
    assert r.status == "not_configured" and not r.enforced


def test_simulate_button_reports_runner_errors(client, monkeypatch):
    assert client.post("/api/simulate/ssh-bruteforce").status_code == 503     # runner URL not configured
    monkeypatch.setenv("PLAYBOOK_RUNNER_URL", "http://127.0.0.1:9")
    r = client.post("/api/simulate/ssh-bruteforce")
    assert r.status_code == 502 and "unreachable" in r.json()["detail"]
    assert client.post("/api/simulate/nope").status_code == 404


def test_ticketing_webhook_adapter(client, app_client, monkeypatch):
    from socportal import responders
    seen = []

    class Fake(httpx.AsyncClient):
        def __init__(self, *a, **k):
            super().__init__(transport=httpx.MockTransport(lambda req: (seen.append(json.loads(req.content)), httpx.Response(201))[1]))
    monkeypatch.setenv("TICKETING_WEBHOOK_URL", "http://tickets.example/hook")
    monkeypatch.setattr(responders.httpx, "AsyncClient", Fake)
    from conftest import ingest_lines
    inc = ingest_lines(app_client, scenarios.ssh_bruteforce_lines("203.0.113.42", 37))["incidents_created"][0]
    assert seen and seen[0]["id"] == inc
    t = next(x for x in client.get(f"/api/incidents/{inc}").json()["incident"]["timeline"] if x["step"] == "ticket")
    assert t["status"] == "ok"

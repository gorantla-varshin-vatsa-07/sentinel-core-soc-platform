"""Full three-service end-to-end test over real HTTP (separate uvicorn processes, real sockets):

login -> Simulate button endpoint (portal -> runner -> portal pipeline) -> detection + persistence
-> approve playbook -> RunnerAdapter -> runner iptables (mock mode) -> actual adapter result (NOT enforced)
-> Wazuh/Shuffle webhook path -> live collector agent (real file) -> upload -> PDF download + inspection
-> restart all services -> persistence confirmed.
"""
import json
import os
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest

from conftest import ROOT, pdf_text

pytestmark = pytest.mark.e2e
PW = "E2e-Admin-Passw0rd"
SECRET = "e2e-service-secret"


def _free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


class Stack:
    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.ports = {"risk": _free_port(), "portal": _free_port(), "runner": _free_port()}
        self.env = {**os.environ,
                    "PYTHONPATH": os.pathsep.join(str(ROOT / p) for p in ("risk-engine", "portal", "playbooks", "reports", "dashboards")),
                    "NO_PROXY": "localhost,127.0.0.1", "no_proxy": "localhost,127.0.0.1", "PYTHONUTF8": "1",
                    "DATA_DIR": str(tmp / "data"), "INCIDENT_DB_PATH": str(tmp / "data" / "incidents.db"),
                    "REPORTS_DIR": str(tmp / "reports"), "NAVIGATOR_LAYER_PATH": str(tmp / "layer.json"),
                    "ENRICHMENT_MODE": "mock", "RESPONSE_ADAPTER": "runner", "IPTABLES_MODE": "mock",
                    "SLACK_WEBHOOK_URL": "", "WEBHOOK_SHARED_SECRET": SECRET, "ADMIN_PASSWORD": PW, "ADMIN_USERNAME": "admin",
                    "PLAYBOOK_DEFAULT_MODE": "dry_run", "PLAYBOOK_ACTIVE": "PB-BF-001", "MAINTENANCE_ENABLED": "true",
                    "RISK_ENGINE_URL": f"http://127.0.0.1:{self.ports['risk']}",
                    "PORTAL_URL": f"http://127.0.0.1:{self.ports['portal']}",
                    "PLAYBOOK_RUNNER_URL": f"http://127.0.0.1:{self.ports['runner']}",
                    "DEMO_ATTACKER_IP": "203.0.113.42", "DEMO_FAILED_ATTEMPTS": "37"}
        self.procs = []

    def url(self, k):
        return f"http://127.0.0.1:{self.ports[k]}"

    def start(self):
        for k, app in (("risk", "riskengine.service:app"), ("portal", "socportal.main:app"), ("runner", "socplaybooks.runner:app")):
            self.procs.append(subprocess.Popen([sys.executable, "-m", "uvicorn", app, "--host", "127.0.0.1", "--port",
                                                str(self.ports[k]), "--log-level", "warning"], env=self.env, cwd=ROOT))
        with httpx.Client(trust_env=False) as c:
            for k in self.ports:
                for _ in range(200):
                    try:
                        if c.get(self.url(k) + "/health", timeout=1).status_code == 200:
                            break
                    except httpx.HTTPError:
                        time.sleep(0.1)
                else:
                    raise RuntimeError(f"{k} did not start")

    def stop(self):
        for p in self.procs:
            p.terminate()
        for p in self.procs:
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
        self.procs = []


def session(stack) -> httpx.Client:
    c = httpx.Client(base_url=stack.url("portal"), trust_env=False, timeout=120)
    r = c.post("/api/auth/login", json={"username": "admin", "password": PW})
    assert r.status_code == 200, r.text
    c.headers["X-CSRF-Token"] = r.json()["csrf_token"]
    return c


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    s = Stack(tmp_path_factory.mktemp("e2e"))
    s.start()
    yield s
    s.stop()


def test_full_three_service_workflow(stack):
    c = session(stack)
    assert c.get("/").status_code == 200 and "Sentinel Core" in c.get("/").text          # UTF-8 template serves

    # 1) the dashboard's "Simulate" button endpoint -> runner -> portal pipeline
    r = c.post("/api/simulate/ssh-bruteforce")
    assert r.status_code == 200, r.text
    sim = r.json()
    assert sim["scenario"] == "ssh-bruteforce" and sim["stored"] == 37 and len(sim["incidents_created"]) == 1
    inc_id = sim["incidents_created"][0]
    assert sim["playbook_runs"][0]["playbook_id"] == "PB-BF-001" and sim["playbook_runs"][0]["state"] == "awaiting_approval"

    # 2) detection + persistence
    d = c.get(f"/api/incidents/{inc_id}").json()
    inc = d["incident"]
    assert inc["category"] == "brute_force" and inc["attack_id"] == "T1110.001" and inc["severity"] in ("high", "critical")
    assert inc["origin"] == "simulation" and inc["event_count"] == 37
    assert len(c.get(f"/api/incidents/{inc_id}/events").json()) == 37
    assert {t["mode"] for t in inc["threat_intel"]} == {"mock"}                     # TI labelled mock, via the risk-engine service
    ov = c.get("/api/overview").json()
    assert ov["incidents"]["total"] == 1 and ov["events"]["total"] == 37 and ov["playbooks"]["pending_approvals"] == 1

    # 3) approve -> RunnerAdapter -> runner /actions/block_ip (IPTABLES_MODE=mock) -> actual result
    ap = c.get("/api/approvals").json()[0]
    run = c.post(f"/api/approvals/{ap['id']}", json={"approve": True, "reason": "e2e"}).json()
    assert run["state"] == "succeeded"
    act = c.get(f"/api/incidents/{inc_id}").json()["actions"][0]
    assert act["adapter"] == "runner" and act["status"] == "executed" and act["confirmed"] == 0
    assert "mock block list" in act["detail"]                                          # runner's own words
    inc = c.get(f"/api/incidents/{inc_id}").json()["incident"]
    assert inc["status"] != "contained" and not any(i["blocked"] for i in inc["iocs"])  # never claims a real block
    blocklist = json.loads((stack.tmp / "data" / "blocklist.json").read_text(encoding="utf-8"))
    assert blocklist["203.0.113.42"]["mode"] == "mock"
    v = c.post(f"/api/actions/{act['id']}/verify").json()
    assert v["effective"] is None and "mock" in v["detail"]

    # 4) PDF report: download over HTTP and inspect its content
    pdf = c.get(f"/api/incidents/{inc_id}/report")
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
    p = stack.tmp / "dl.pdf"; p.write_bytes(pdf.content)
    text = pdf_text(p)
    for needle in (inc_id, "203.0.113.42", "T1110.001", "SOC-BF-001", "homelab-srv01", "block_ip"):
        assert needle in text, needle

    # 5) Wazuh -> Shuffle-compatible webhook path (token in query, as Wazuh's integration sends it)
    sys.path.insert(0, str(ROOT / "playbooks"))
    from socplaybooks import scenarios
    lines = scenarios.ssh_bruteforce_lines("203.0.113.77", 15, "bastion", "root")
    alert = scenarios.wazuh_alert_from_lines(lines, "203.0.113.77", "bastion", "root")
    with httpx.Client(trust_env=False, timeout=60) as raw:
        h = raw.post(f"{stack.url('runner')}/hooks/shuffle?token={SECRET}", json={"all_fields": alert})
        assert h.status_code == 200 and h.json()["incidents_created"]
        assert raw.post(f"{stack.url('runner')}/hooks/shuffle", json={"all_fields": alert}).status_code == 401

    # 6) live collector agent tailing a real file -> shared pipeline
    src = c.post("/api/sources", json={"name": "web01", "os": "linux", "kind": "agent", "criticality": "high"}).json()
    log = stack.tmp / "auth.log"
    log.write_text("", encoding="utf-8")
    state = stack.tmp / "agent_state.json"
    agent = [sys.executable, str(ROOT / "scripts" / "collector" / "socshield_agent.py"), "--server", stack.url("portal"),
             "--token", src["token"], "--file", str(log), "--state", str(state), "--once"]
    assert subprocess.run(agent, env=stack.env, capture_output=True, text=True, timeout=60).returncode == 0
    assert c.get("/api/sources").json()[0]["status"] == "connected"
    with log.open("a", encoding="utf-8") as f:
        f.write("\n".join(scenarios.ssh_bruteforce_lines("198.51.100.61", 14, "web01", "admin")) + "\n")
    out = subprocess.run(agent, env=stack.env, capture_output=True, text=True, timeout=60)
    assert out.returncode == 0 and "sent 14 lines" in out.stdout, out.stdout + out.stderr
    live = [i for i in c.get("/api/incidents?origin=live").json()["items"] if "198.51.100.61" in i["title"]]
    assert live and live[0]["origin"] == "live"
    srcrow = c.get("/api/sources").json()[0]
    assert srcrow["events_received"] == 14 and srcrow["events_processed"] == 14

    # 7) upload over HTTP
    up = c.post("/api/imports/preview?filename=firewall.csv", content=(ROOT / "tests" / "fixtures" / "firewall.csv").read_bytes(),
                headers={"Content-Type": "application/octet-stream"}).json()
    c.post(f"/api/imports/{up['import_id']}/process", json={})
    for _ in range(50):
        m = c.get(f"/api/imports/{up['import_id']}").json()
        if m["status"] in ("completed", "failed"):
            break
        time.sleep(0.2)
    assert m["status"] == "completed" and m["incidents_created"] == 1

    # 8) restart every service and confirm persistence
    before = c.get("/api/incidents?limit=200").json()
    stack.stop()
    stack.start()
    c2 = session(stack)
    after = c2.get("/api/incidents?limit=200").json()
    assert after["total"] == before["total"] >= 4
    assert {i["id"] for i in after["items"]} == {i["id"] for i in before["items"]}
    d2 = c2.get(f"/api/incidents/{inc_id}").json()
    assert d2["actions"][0]["status"] == "executed" and d2["runs"][0]["state"] == "succeeded"
    assert c2.get(f"/api/incidents/{inc_id}/report").status_code == 200
    assert c2.get("/api/sources").json()[0]["events_received"] == 14
    audit = {a["action"] for a in c2.get("/api/audit?limit=500").json()}
    assert {"simulate", "approval.approved", "response.executed", "source.created", "import.completed"} <= audit

#!/usr/bin/env python3
"""Send a synthetic Wazuh SSH brute-force alert (wrapped exactly like Wazuh's `shuffle` integration) to the
runner's Shuffle-compatible webhook, i.e. the same path a real Wazuh manager uses.
Usage: python scripts/simulate_bruteforce.py [--ip 203.0.113.42] [--attempts 37] [--url http://localhost:8082/hooks/shuffle]"""
import argparse
import json
import os
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "playbooks"))
from socplaybooks import scenarios  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--ip", default=os.getenv("DEMO_ATTACKER_IP", "203.0.113.42"))
ap.add_argument("--attempts", type=int, default=int(os.getenv("DEMO_FAILED_ATTEMPTS", "37")))
ap.add_argument("--url", default=f"http://{os.getenv('SIM_RUNNER_HOST', 'localhost')}:{os.getenv('PLAYBOOK_RUNNER_PORT', '8082')}/hooks/shuffle")
a = ap.parse_args()
host, user = os.getenv("DEMO_TARGET_HOST", "homelab-srv01"), os.getenv("DEMO_TARGET_USER", "root")
alert = scenarios.wazuh_alert_from_lines(scenarios.ssh_bruteforce_lines(a.ip, a.attempts, host, user), a.ip, host, user)
payload = {"severity": 3, "pretext": "WAZUH Alert", "title": alert["rule"]["description"], "text": alert["full_log"],
           "rule_id": alert["rule"]["id"], "timestamp": alert["timestamp"], "id": alert["id"], "all_fields": alert}
req = urllib.request.Request(a.url, data=json.dumps(payload).encode(), method="POST",
                             headers={"Content-Type": "application/json", "X-SOCShield-Token": os.getenv("WEBHOOK_SHARED_SECRET", "")})
with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=120) as r:
    res = json.loads(r.read().decode())
print(json.dumps({k: res.get(k) for k in ("received", "stored", "duplicates", "incidents_created", "incidents_updated",
                                          "playbook_runs", "recurrences", "errors")}, indent=2))
sys.exit(0 if not res.get("errors") else 1)

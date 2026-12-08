"""
Playbook runner (FastAPI) — integration edge + enforcement point.

  POST /hooks/shuffle                 Shuffle-compatible webhook. Wazuh's `shuffle` integration (or a Shuffle workflow's
                                      HTTP action) posts alerts here; they are forwarded into the portal pipeline.
  POST /simulate/{scenario}           generate benign synthetic events and send them through the portal pipeline
  POST /actions/block_ip              response adapter backend: iptables block (IPTABLES_MODE=mock|live)
  POST /actions/unblock_ip            rollback
  POST /actions/verify_block          is the rule still in place?

All endpoints require the shared service token (X-SOCShield-Token header, or ?token= for Wazuh).

Change from v1.0: the runner no longer scores alerts and creates incidents by itself. Detection, scoring, incidents
and playbook decisions now live in ONE pipeline in the portal, so live, uploaded and simulated events are handled
identically and duplicate alerts correlate. The runner keeps what must run near the host: webhook intake and iptables.
"""
from __future__ import annotations

import json
import logging
import os
import secrets
from datetime import datetime, timezone

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

from . import scenarios, settings
from .actions import firewall
from .wazuh import summarize, unwrap

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
log = logging.getLogger("socshield.runner")
VERSION = "2.0"
app = FastAPI(title="Sentinel Core Playbook Runner", version=VERSION)


def require_token(x_socshield_token: str | None = Header(default=None), token: str | None = None):
    secret = settings.env("WEBHOOK_SHARED_SECRET")
    if not secret:
        raise HTTPException(503, "WEBHOOK_SHARED_SECRET not configured; runner endpoints are disabled")
    if not secrets.compare_digest(x_socshield_token or token or "", secret):
        raise HTTPException(401, "bad or missing X-SOCShield-Token")


async def _portal(path: str, body: dict, origin: str) -> dict:
    url = f"{settings.portal_url()}{path}"
    try:
        async with httpx.AsyncClient(timeout=120, trust_env=False) as c:   # internal hop: never via a system proxy
            r = await c.post(url, params={"origin": origin}, json=body, headers=settings.token_headers())
    except httpx.HTTPError as exc:
        raise HTTPException(502, f"portal unreachable at {settings.portal_url()}: {type(exc).__name__}")
    if r.status_code >= 400:
        raise HTTPException(502, f"portal returned HTTP {r.status_code}: {r.text[:300]}")
    return r.json()


def _log(entry: dict) -> None:
    with (settings.data_dir() / "runner.log.jsonl").open("a", encoding="utf-8") as f:
        f.write(json.dumps({"ts": datetime.now(timezone.utc).isoformat(), **entry}, ensure_ascii=False) + "\n")


@app.get("/health")
def health():
    return {"status": "ok", "service": "playbook-runner", "version": VERSION, "portal": settings.portal_url(),
            "iptables_mode": settings.env("IPTABLES_MODE", "mock")}


@app.post("/hooks/shuffle", dependencies=[Depends(require_token)])
async def shuffle_hook(payload: dict):
    alert = unwrap(payload)
    a = summarize(alert)
    res = await _portal("/api/internal/ingest/wazuh", alert, "live")
    _log({"hook": "shuffle", "rule_id": a["rule_id"], "srcip": a["srcip"], "incidents": res.get("incidents_created", [])})
    return res


SIMS = {
    "ssh-bruteforce": None, "repeat-attack": None,
    "password-spray": lambda: ("lines", scenarios.password_spray_lines()),
    "port-scan": lambda: ("lines", scenarios.port_scan_lines()),
    "phishing": lambda: ("records", scenarios.phishing_records()),
    "ransomware": lambda: ("records", scenarios.ransomware_records()),
    "c2-beacon": lambda: ("records", scenarios.c2_beacon_records()),
    "privesc": lambda: ("lines", scenarios.privesc_lines()),
    "persistence": lambda: ("records", scenarios.persistence_records()),
    "low-risk": lambda: ("lines", scenarios.low_risk_lines()),
}


@app.post("/simulate/{name}", dependencies=[Depends(require_token)])
async def simulate(name: str, srcip: str | None = None, attempts: int | None = None):
    if name not in SIMS:
        raise HTTPException(404, f"no simulator named {name}")
    if name in ("ssh-bruteforce", "repeat-attack"):
        ip = srcip or (settings.env("DEMO_ATTACKER_IP", "203.0.113.42") if name == "ssh-bruteforce" else "203.0.113.99")
        host, user = settings.env("DEMO_TARGET_HOST", "homelab-srv01"), settings.env("DEMO_TARGET_USER", "root")
        lines = scenarios.ssh_bruteforce_lines(ip, attempts, host, user)
        res = await _portal("/api/internal/ingest/wazuh", scenarios.wazuh_alert_from_lines(lines, ip, host, user), "simulation")
    else:
        kind, data = SIMS[name]()
        body = {"lines": data, "format": "linux_syslog"} if kind == "lines" else {"records": data, "format": "jsonl"}
        res = await _portal("/api/internal/ingest/events", body, "simulation")
    _log({"simulate": name, "incidents": res.get("incidents_created", []), "stored": res.get("stored")})
    return {"scenario": name, **res}


class IPBody(BaseModel):
    ip: str
    reason: str = "socshield"


@app.post("/actions/block_ip", dependencies=[Depends(require_token)])
def block(body: IPBody):
    r = firewall.block_ip(body.ip, body.reason)
    _log({"action": "block_ip", "ip": body.ip, "status": r["status"], "mode": r["mode"]})
    return r


@app.post("/actions/unblock_ip", dependencies=[Depends(require_token)])
def unblock(body: IPBody):
    r = firewall.unblock_ip(body.ip)
    _log({"action": "unblock_ip", "ip": body.ip, "status": r["status"], "mode": r["mode"]})
    return r


@app.post("/actions/verify_block", dependencies=[Depends(require_token)])
def verify(body: IPBody):
    return firewall.verify_block(body.ip)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=os.getenv("PLAYBOOK_RUNNER_HOST", "127.0.0.1"), port=int(os.getenv("PLAYBOOK_RUNNER_PORT", "8082")))

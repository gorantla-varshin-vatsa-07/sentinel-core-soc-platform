"""Shared fixtures: every test gets an isolated data dir, database and safe (mock) configuration."""
from __future__ import annotations

import re
import zlib
from pathlib import Path

import pytest

ADMIN_PW = "Admin-Passw0rd-Test"
SERVICE = "test-service-secret"
ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    for k, v in {
        "DATA_DIR": str(tmp_path / "data"), "INCIDENT_DB_PATH": str(tmp_path / "data" / "incidents.db"),
        "REPORTS_DIR": str(tmp_path / "reports"), "NAVIGATOR_LAYER_PATH": str(tmp_path / "layer.json"),
        "ENRICHMENT_MODE": "mock", "RESPONSE_ADAPTER": "mock", "IPTABLES_MODE": "mock", "MOCK_ADAPTER_FAIL": "false",
        "WEBHOOK_SHARED_SECRET": SERVICE, "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": ADMIN_PW,
        "PLAYBOOK_DEFAULT_MODE": "dry_run", "PLAYBOOK_ACTIVE": "PB-BF-001", "MAINTENANCE_ENABLED": "false",
        "SLACK_WEBHOOK_URL": "", "TICKETING_WEBHOOK_URL": "", "JIRA_URL": "", "LLM_API_URL": "", "LLM_API_KEY": "",
        "RISK_ENGINE_URL": "", "PLAYBOOK_RUNNER_URL": "", "ALERT_MIN_SEVERITY": "high", "MAX_UPLOAD_MB": "2",
        "LOGIN_RATE_LIMIT_PER_MINUTE": "1000", "UPLOAD_RATE_LIMIT_PER_MINUTE": "1000",
        "VIRUSTOTAL_API_KEY": "", "ABUSEIPDB_API_KEY": "", "URLHAUS_AUTH_KEY": "",
    }.items():
        monkeypatch.setenv(k, v)
    from socportal import db as dbmod
    from socportal.security import limiter
    dbmod.reset_default()
    limiter.hits.clear()
    yield tmp_path
    dbmod.reset_default()


class Client:
    """TestClient wrapper that logs in and sends the CSRF header automatically."""

    def __init__(self, tc, csrf):
        self.tc, self.csrf = tc, csrf

    def __getattr__(self, name):
        return getattr(self.tc, name)

    def _h(self, kw):
        kw.setdefault("headers", {})
        kw["headers"].setdefault("X-CSRF-Token", self.csrf)
        return kw

    def post(self, url, **kw):
        return self.tc.post(url, **self._h(kw))

    def patch(self, url, **kw):
        return self.tc.patch(url, **self._h(kw))

    def put(self, url, **kw):
        return self.tc.put(url, **self._h(kw))

    def delete(self, url, **kw):
        return self.tc.delete(url, **self._h(kw))


def login(tc, user="admin", pw=ADMIN_PW) -> Client:
    r = tc.post("/api/auth/login", json={"username": user, "password": pw})
    assert r.status_code == 200, r.text
    return Client(tc, r.json()["csrf_token"])


@pytest.fixture
def app_client(isolated_env):
    from fastapi.testclient import TestClient
    from socportal.main import app
    with TestClient(app) as tc:
        yield tc


@pytest.fixture
def client(app_client) -> Client:
    return login(app_client)


def make_user(client: Client, name: str, role: str, pw: str = "Analyst-Passw0rd-1") -> None:
    r = client.post("/api/users", json={"username": name, "password": pw, "role": role})
    assert r.status_code == 201, r.text


SVC = {"X-SOCShield-Token": SERVICE}


def ingest_lines(tc, lines, origin="simulation"):
    r = tc.post(f"/api/internal/ingest/events?origin={origin}", json={"lines": lines, "format": "linux_syslog"}, headers=SVC)
    assert r.status_code == 200, r.text
    return r.json()


def ingest_records(tc, records, origin="simulation", fmt="jsonl"):
    r = tc.post(f"/api/internal/ingest/events?origin={origin}", json={"records": records, "format": fmt}, headers=SVC)
    assert r.status_code == 200, r.text
    return r.json()


def pdf_text(path: str | Path) -> str:
    """Extract text-ish content from a reportlab PDF (inflates content streams)."""
    data = Path(path).read_bytes()
    out = []
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\n?endstream", data, re.S):
        chunk = m.group(1)
        for attempt in (chunk, chunk.strip()):
            try:
                out.append(zlib.decompress(attempt).decode("latin-1"))
                break
            except zlib.error:
                try:
                    import base64
                    out.append(zlib.decompress(base64.a85decode(attempt, adobe=True, ignorechars=b" \t\n\r\x0b")).decode("latin-1"))
                    break
                except Exception:
                    continue
    return "\n".join(out)

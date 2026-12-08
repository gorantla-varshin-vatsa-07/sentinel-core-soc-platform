"""Response adapters and notifiers — isolated, testable, honest.

AdapterResult.enforced is True ONLY when a real enforcement point (iptables in live mode, Wazuh active
response) confirmed the change. The mock adapter records what it *would* do and always reports
enforced=False. The UI and reports show "blocked" only when enforced is True.

RESPONSE_ADAPTER = mock (default) | runner (playbook-runner -> iptables, honours IPTABLES_MODE) | wazuh
"""
from __future__ import annotations

import base64
import ipaddress
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

import httpx

from . import settings


@dataclass
class AdapterResult:
    status: str                 # executed | failed | not_configured | skipped
    adapter: str
    mode: str                   # mock | live | dry_run
    enforced: bool = False
    detail: str = ""
    data: dict[str, Any] = field(default_factory=dict)

    def dict(self) -> dict:
        return asdict(self)


def allowlisted(ip: str) -> str | None:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid"
    for net in settings.block_allowlist():
        try:
            if a in ipaddress.ip_network(net, strict=False):
                return net
        except ValueError:
            continue
    return None


class MockAdapter:
    name = "mock"

    def _fail(self) -> bool:
        return settings.env_bool("MOCK_ADAPTER_FAIL", False)   # test switch: simulate an adapter outage

    async def execute(self, action: str, target: str, params: dict) -> AdapterResult:
        if self._fail():
            return AdapterResult("failed", self.name, "mock", False, "mock adapter configured to fail (MOCK_ADAPTER_FAIL=true)")
        p = settings.data_dir() / "mock_response_actions.jsonl"
        with p.open("a", encoding="utf-8") as f:
            f.write(json.dumps({"ts": datetime.now(timezone.utc).isoformat(), "action": action, "target": target,
                                "params": params}) + "\n")
        return AdapterResult("executed", self.name, "mock", False,
                             f"MOCK: {action} {target} recorded; nothing was changed on any firewall or host")

    async def rollback(self, action: str, target: str) -> AdapterResult:
        if self._fail():
            return AdapterResult("failed", self.name, "mock", False, "mock adapter configured to fail")
        return AdapterResult("executed", self.name, "mock", False, f"MOCK: rollback of {action} {target} recorded")

    async def verify(self, action: str, target: str) -> dict:
        return {"effective": None, "detail": "mock adapter cannot verify enforcement (nothing was enforced)"}


class RunnerAdapter:
    """Calls the playbook-runner, which owns iptables (mock or live per IPTABLES_MODE)."""
    name = "runner"

    def _url(self) -> str:
        return settings.runner_url()

    async def _post(self, path: str, body: dict) -> dict:
        async with httpx.AsyncClient(timeout=settings.env_float("RESPONSE_TIMEOUT_SECONDS", 15), trust_env=False) as c:
            r = await c.post(f"{self._url()}{path}", json=body, headers={"X-SOCShield-Token": settings.service_token()})
            r.raise_for_status()
            return r.json()

    async def execute(self, action: str, target: str, params: dict) -> AdapterResult:
        if action != "block_ip":
            return AdapterResult("not_configured", self.name, "live", False, f"runner adapter does not support {action}")
        if not self._url():
            return AdapterResult("not_configured", self.name, "live", False, "PLAYBOOK_RUNNER_URL not set")
        try:
            r = await self._post("/actions/block_ip", {"ip": target, "reason": params.get("reason", "socshield")})
        except Exception as exc:
            return AdapterResult("failed", self.name, "live", False, f"runner unreachable or error: {type(exc).__name__}: {exc}"[:300])
        ok = r.get("status") == "ok"
        enforced = ok and r.get("mode") == "live"
        return AdapterResult("executed" if ok else ("skipped" if r.get("status") == "skipped" else "failed"),
                             self.name, r.get("mode", "mock"), enforced, r.get("detail", ""), {"commands": r.get("commands", [])})

    async def rollback(self, action: str, target: str) -> AdapterResult:
        try:
            r = await self._post("/actions/unblock_ip", {"ip": target})
        except Exception as exc:
            return AdapterResult("failed", self.name, "live", False, f"runner error: {exc}"[:300])
        return AdapterResult("executed" if r.get("status") == "ok" else "failed", self.name, r.get("mode", "mock"),
                             r.get("mode") == "live", r.get("detail", ""), {"commands": r.get("commands", [])})

    async def verify(self, action: str, target: str) -> dict:
        try:
            r = await self._post("/actions/verify_block", {"ip": target})
            return {"effective": r.get("effective"), "detail": r.get("detail", "")}
        except Exception as exc:
            return {"effective": None, "detail": f"verification failed: {exc}"[:200]}


class WazuhActiveResponseAdapter:
    """Wazuh API active response (firewall-drop). Implemented against the Wazuh 4.x API; not exercised in CI."""
    name = "wazuh"

    async def execute(self, action: str, target: str, params: dict) -> AdapterResult:
        url, user, pw = settings.env("WAZUH_API_URL"), settings.env("WAZUH_API_USERNAME"), settings.env("WAZUH_API_PASSWORD")
        if not (url and user and pw):
            return AdapterResult("not_configured", self.name, "live", False, "WAZUH_API_URL/USERNAME/PASSWORD not set")
        if action != "block_ip":
            return AdapterResult("not_configured", self.name, "live", False, f"wazuh adapter does not support {action}")
        agents = params.get("agent_ids") or settings.env("WAZUH_AR_AGENTS", "all")
        try:
            async with httpx.AsyncClient(verify=settings.env_bool("WAZUH_API_VERIFY_TLS", False), timeout=15) as c:
                auth = base64.b64encode(f"{user}:{pw}".encode()).decode()
                t = await c.post(f"{url}/security/user/authenticate", headers={"Authorization": f"Basic {auth}"})
                t.raise_for_status()
                token = t.json()["data"]["token"]
                r = await c.put(f"{url}/active-response", params={"agents_list": agents},
                                headers={"Authorization": f"Bearer {token}"},
                                json={"command": "!firewall-drop", "arguments": [], "alert": {"data": {"srcip": target}}})
                ok = r.status_code < 300 and r.json().get("error", 1) == 0
        except Exception as exc:
            return AdapterResult("failed", self.name, "live", False, f"Wazuh API error: {type(exc).__name__}: {exc}"[:300])
        return AdapterResult("executed" if ok else "failed", self.name, "live", ok,
                             "Wazuh accepted firewall-drop" if ok else f"Wazuh API rejected request: HTTP {r.status_code}")

    async def rollback(self, action: str, target: str) -> AdapterResult:
        return AdapterResult("not_configured", self.name, "live", False,
                             "firewall-drop expires via the Wazuh AR timeout configured in ossec.conf")

    async def verify(self, action: str, target: str) -> dict:
        return {"effective": None, "detail": "Wazuh AR does not expose rule state via API"}


def get_adapter(name: str | None = None):
    n = (name or settings.response_adapter()).lower()
    return {"runner": RunnerAdapter, "wazuh": WazuhActiveResponseAdapter}.get(n, MockAdapter)()


# --------------------------------------------------------------------------- notifications
EMOJI = {"critical": ":rotating_light:", "high": ":red_circle:", "medium": ":large_orange_circle:", "low": ":large_green_circle:"}


def slack_message(inc, headline: str | None = None) -> dict:
    link = f"{settings.portal_public_url()}/#/incidents/{inc.id}"
    head = headline or f"{EMOJI.get(inc.severity.value, '')} {inc.severity.value.upper()} · {inc.title}"
    ioc = ", ".join(i.value for i in inc.iocs[:3]) or "-"
    return {"text": head, "blocks": [
        {"type": "header", "text": {"type": "plain_text", "text": head[:150]}},
        {"type": "section", "fields": [
            {"type": "mrkdwn", "text": f"*Incident*\n<{link}|{inc.id}>"},
            {"type": "mrkdwn", "text": f"*ATT&CK*\n{inc.attack_id or 'not mapped'}"},
            {"type": "mrkdwn", "text": f"*Indicators*\n`{ioc}`"},
            {"type": "mrkdwn", "text": f"*Risk / confidence*\n{inc.risk_score}/100 · {inc.confidence_label or '-'}"},
            {"type": "mrkdwn", "text": f"*Hosts*\n{', '.join(inc.hosts[:3]) or '-'}"},
            {"type": "mrkdwn", "text": f"*Status*\n{inc.status.value}"}]},
        {"type": "context", "elements": [{"type": "mrkdwn", "text": (inc.rationale or "")[:300]}]}]}


async def notify_slack(message: dict) -> dict:
    hook = settings.env("SLACK_WEBHOOK_URL")
    if hook:
        try:
            async with httpx.AsyncClient(timeout=15) as c:
                r = await c.post(hook, json=message)
            ok = r.status_code < 300
            return {"status": "ok" if ok else "error", "mode": "live",
                    "detail": f"Slack webhook HTTP {r.status_code}" + ("" if ok else f": {r.text[:120]}")}
        except Exception as exc:
            return {"status": "error", "mode": "live", "detail": f"Slack unreachable: {type(exc).__name__}"}
    p = settings.slack_outbox_path()
    with p.open("a", encoding="utf-8") as f:
        f.write(json.dumps({"received_at": datetime.now(timezone.utc).isoformat(), "message": message}, ensure_ascii=False) + "\n")
    return {"status": "ok", "mode": "mock",
            "detail": f"MOCK: written to the portal Slack outbox ({settings.env('SLACK_CHANNEL_LABEL', '#soc-alerts')}); SLACK_WEBHOOK_URL not set"}


async def create_external_ticket(inc) -> dict:
    """Optional ticketing: generic webhook (TICKETING_WEBHOOK_URL) or Jira Cloud (JIRA_*). Built-in queue works without either."""
    body = {"id": inc.id, "title": inc.title, "severity": inc.severity.value, "risk_score": inc.risk_score,
            "attack_id": inc.attack_id, "category": inc.category, "url": f"{settings.portal_public_url()}/#/incidents/{inc.id}",
            "summary": inc.rationale}
    hook = settings.env("TICKETING_WEBHOOK_URL")
    jira = settings.env("JIRA_URL")
    try:
        if hook:
            async with httpx.AsyncClient(timeout=15) as c:
                r = await c.post(hook, json=body)
            return {"status": "ok" if r.status_code < 300 else "error", "mode": "live", "system": "webhook",
                    "detail": f"ticket webhook HTTP {r.status_code}"}
        if jira and settings.env("JIRA_API_TOKEN"):
            auth = (settings.env("JIRA_EMAIL"), settings.env("JIRA_API_TOKEN"))
            async with httpx.AsyncClient(timeout=15, auth=auth) as c:
                r = await c.post(f"{jira.rstrip('/')}/rest/api/2/issue", json={"fields": {
                    "project": {"key": settings.env("JIRA_PROJECT", "SOC")}, "issuetype": {"name": settings.env("JIRA_ISSUE_TYPE", "Task")},
                    "summary": f"[{inc.severity.value.upper()}] {inc.title}"[:250],
                    "description": f"{inc.rationale}\n\nSentinel Core: {body['url']}"}})
            ok = r.status_code < 300
            return {"status": "ok" if ok else "error", "mode": "live", "system": "jira",
                    "detail": f"Jira issue {r.json().get('key')}" if ok else f"Jira HTTP {r.status_code}"}
    except Exception as exc:
        return {"status": "error", "mode": "live", "system": "webhook" if hook else "jira", "detail": f"{type(exc).__name__}: {exc}"[:200]}
    return {"status": "skipped", "mode": "not_configured", "system": None,
            "detail": "no external ticketing configured — incident tracked in the built-in queue"}

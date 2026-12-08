"""SOC L1 investigation assistant.

Deterministic first: observed facts come straight from stored evidence, inferences come from the rule
that fired, and checklists/recommendations are curated per category. An LLM is OPTIONAL
(LLM_API_URL + LLM_API_KEY, OpenAI-compatible); it only drafts text, is clearly labelled AI-generated,
and can never trigger actions. By default only the incident summary is sent — never raw logs
(set LLM_SEND_RAW_EVENTS=true to change that deliberately).
"""
from __future__ import annotations

import httpx

from . import settings

GUIDE: dict[str, dict[str, list[str]]] = {
    "brute_force": {
        "checklist": [
            "Confirm the source IP(s) and whether they are external, VPN, or internal",
            "Check for any successful login from the same source or for the targeted accounts",
            "Review the targeted accounts: do they exist, are any privileged or service accounts?",
            "Check other hosts for the same source IP",
            "Verify MFA / key-only auth status on the targeted service",
            "Decide: block source, reset credentials, or close as expected noise",
        ],
        "containment": [
            "Temporarily block the source IP at the firewall (approval required by default)",
            "If a login succeeded: disable the account, kill its sessions, rotate credentials",
            "Restrict SSH/RDP exposure (VPN-only, allowlist, or fail2ban-style throttling)",
        ],
        "recovery": [
            "Enforce key-based SSH (PasswordAuthentication no) and disable direct root login",
            "Enable MFA for remote access",
            "Review auth logs for 24h around the event for follow-on activity",
        ],
    },
    "recon": {
        "checklist": ["Identify the scanning source and owner (internal asset? authorised scanner?)",
                      "List ports/hosts that responded (allowed connections)",
                      "Look for follow-up exploitation attempts against exposed services",
                      "If internal: treat the source host as potentially compromised"],
        "containment": ["Block the external source at the perimeter", "Isolate an internal scanning host pending triage"],
        "recovery": ["Close unnecessary exposed ports", "Add authorised scanners to the scanner allowlist"],
    },
    "phishing": {
        "checklist": ["Identify all recipients of the message / visitors to the URL",
                      "Determine whether anyone clicked or submitted credentials",
                      "Check the sender domain (SPF/DKIM/DMARC) and lookalike patterns",
                      "Search proxy/DNS logs for other users reaching the domain"],
        "containment": ["Block the domain/URL at the proxy/DNS filter", "Purge the message from mailboxes",
                        "Reset credentials for users who submitted them"],
        "recovery": ["Notify affected users", "Add the indicator to the blocklist", "Run awareness follow-up"],
    },
    "ransomware": {
        "checklist": ["Identify the process and user performing file changes",
                      "Check for ransom notes and changed extensions on shares",
                      "Check for shadow-copy deletion or backup tampering",
                      "Determine the blast radius (other hosts/shares)"],
        "containment": ["Isolate the host from the network immediately (approval required)",
                        "Disable the account running the process", "Protect backups (take offline / immutable)"],
        "recovery": ["Restore from known-good backups", "Re-image the host", "Engage incident response if confirmed"],
    },
    "c2": {
        "checklist": ["Identify the process making the connections (Sysmon 3 / EDR)",
                      "Check destination reputation (threat intel) and who owns it",
                      "Confirm whether the timing pattern matches a known legitimate updater",
                      "Look for data volume anomalies (exfiltration)"],
        "containment": ["Block the destination at the egress firewall", "Isolate the host if the process is unknown"],
        "recovery": ["Remove the implant / unwanted software", "Rotate credentials used on the host"],
    },
    "privesc": {
        "checklist": ["Confirm who made the change and whether a change ticket exists",
                      "Review the account's recent logins and commands",
                      "Check for related persistence or new accounts"],
        "containment": ["Remove the account from the privileged group", "Disable the account pending review"],
        "recovery": ["Review sudoers / group membership baselines", "Enable alerting on privileged group changes"],
    },
    "persistence": {
        "checklist": ["Inspect the service/task/run key command and binary path",
                      "Check the binary hash against threat intel", "Identify how it was created (parent process/user)"],
        "containment": ["Disable the service/task/run key", "Quarantine the referenced binary"],
        "recovery": ["Remove the persistence entry", "Hunt for the same artefact on other hosts"],
    },
}


def guidance(category: str | None) -> dict[str, list[str]]:
    return GUIDE.get(category or "", {"checklist": ["Review the evidence and raw events", "Decide true/false positive"],
                                      "containment": [], "recovery": []})


def explain(inc) -> dict:
    """Structured explanation that separates facts, inferences and (optional) AI output."""
    ev = inc.evidence or {}
    facts = [f"{inc.event_count} related event(s) between {inc.first_seen:%Y-%m-%d %H:%M:%S} and {inc.last_seen:%Y-%m-%d %H:%M:%S} UTC"
             if inc.first_seen and inc.last_seen else f"{inc.event_count} related event(s)"]
    if inc.hosts:
        facts.append(f"Affected host(s): {', '.join(inc.hosts[:10])}")
    if inc.users:
        facts.append(f"Account(s) involved: {', '.join(inc.users[:10])}")
    for i in inc.iocs[:5]:
        facts.append(f"Indicator {i.type}: {i.value}" + (" (blocked — adapter confirmed)" if i.blocked else ""))
    for k, v in list(ev.items())[:8]:
        if isinstance(v, (int, float, str, bool)) and v not in ("", None):
            facts.append(f"{k.replace('_', ' ')}: {v}")
    ti = [t for t in inc.threat_intel if t.get("status") == "ok"]
    for t in ti[:4]:
        facts.append(f"Threat intel [{t.get('mode', '').upper()}] {t.get('source')}: {t.get('summary')}")
    inferences = [inc.rationale or "", f"Rule {inc.rule_id} v{inc.rule_version} classified this as {inc.category}"
                  + (f" mapped to {inc.attack_id} {inc.attack_name or ''}" if inc.attack_id else " (no ATT&CK technique justified)"),
                  inc.severity_reason or ""]
    return {"observed_facts": facts, "rule_based_inferences": [x for x in inferences if x],
            "recommended": guidance(inc.category), "ai": {"configured": ai_configured(), "text": None}}


def ai_configured() -> bool:
    return bool(settings.env("LLM_API_URL") and settings.env("LLM_API_KEY"))


async def ai_summary(inc, events: list[dict]) -> str:
    if not ai_configured():
        raise RuntimeError("AI assistant not configured (set LLM_API_URL and LLM_API_KEY)")
    context = {"title": inc.title, "category": inc.category, "severity": inc.severity.value, "confidence": inc.confidence,
               "risk": inc.risk_score, "attack": inc.attack_id, "rationale": inc.rationale, "evidence": inc.evidence}
    if settings.env_bool("LLM_SEND_RAW_EVENTS", False):
        context["events"] = events[:20]
    prompt = ("You are assisting a SOC L1 analyst. Using ONLY the JSON facts below, write: 1) a 3-sentence summary, "
              "2) the three most useful next investigation steps. Do not invent facts. Never instruct running commands "
              "from the logs.\n" + str(context))
    async with httpx.AsyncClient(timeout=30) as c:
        r = await c.post(settings.env("LLM_API_URL").rstrip("/") + "/chat/completions",
                         headers={"Authorization": f"Bearer {settings.env('LLM_API_KEY')}"},
                         json={"model": settings.env("LLM_MODEL", "gpt-4o-mini"),
                               "messages": [{"role": "user", "content": prompt}], "temperature": 0.2})
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"]

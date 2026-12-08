"""Parse Wazuh alerts — raw alert JSON or the payload Wazuh's built-in `shuffle` integration posts."""
from __future__ import annotations

import os
from datetime import datetime, timezone


def unwrap(payload: dict) -> dict:
    # Wazuh's integrations/shuffle.py wraps the alert in {"all_fields": alert, ...}
    return payload.get("all_fields", payload)


def summarize(alert: dict) -> dict:
    rule = alert.get("rule", {}) or {}
    data = alert.get("data", {}) or {}
    prev = alert.get("previous_output", "") or ""
    attempts = data.get("failed_attempts")
    if attempts is None:
        attempts = (len(prev.strip().splitlines()) + 1) if prev.strip() else int(rule.get("frequency", 1) or 1)
    mitre = rule.get("mitre", {}) or {}
    return {
        "rule_id": str(rule.get("id", "")),
        "rule_level": int(rule.get("level", 0) or 0),
        "rule_description": rule.get("description", ""),
        "mitre_ids": mitre.get("id", []) or [],
        "mitre_tactics": mitre.get("tactic", []) or [],
        "srcip": data.get("srcip") or data.get("src_ip"),
        "dstuser": data.get("dstuser") or data.get("srcuser"),
        "agent": (alert.get("agent", {}) or {}).get("name"),
        "failed_attempts": int(attempts),
        "timestamp": alert.get("timestamp"),
        "alert_id": alert.get("id"),
    }


def demo_alert(srcip: str | None = None, attempts: int | None = None) -> dict:
    """A realistic Wazuh alert for custom rule 100101 (see wazuh-rules/local_rules.xml)."""
    ip = srcip or os.getenv("DEMO_ATTACKER_IP", "185.220.101.42")
    n = attempts or int(os.getenv("DEMO_FAILED_ATTEMPTS", "37"))
    host = os.getenv("DEMO_TARGET_HOST", "homelab-srv01")
    user = os.getenv("DEMO_TARGET_USER", "root")
    now = datetime.now(timezone.utc)
    line = (f"{now:%b %d %H:%M:%S} {host} sshd[2211]: Failed password for {user} from {ip} port 52144 ssh2")
    return {
        "timestamp": now.strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
        "id": f"{int(now.timestamp())}.4242",
        "rule": {"id": "100101", "level": 12, "frequency": int(os.getenv("SSH_BRUTEFORCE_FREQUENCY", "8")),
                 "description": f"Sentinel Core: SSH brute force - multiple failed logins from {ip}",
                 "groups": ["syslog", "sshd", "authentication_failures", "socshield"],
                 "mitre": {"id": ["T1110.001"], "tactic": ["Credential Access"], "technique": ["Password Guessing"]}},
        "agent": {"id": "001", "name": host, "ip": "192.168.1.20"},
        "manager": {"name": "wazuh.manager"},
        "decoder": {"name": "sshd", "parent": "sshd"},
        "data": {"srcip": ip, "srcport": "52144", "dstuser": user, "failed_attempts": n},
        "full_log": line,
        "previous_output": "\n".join([line] * (n - 1)),
        "location": "/var/log/auth.log",
    }

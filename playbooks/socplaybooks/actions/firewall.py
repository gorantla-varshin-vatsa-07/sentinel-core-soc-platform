"""iptables containment. IPTABLES_MODE=mock records the exact commands; live runs them (no shell)."""
from __future__ import annotations

import ipaddress
import json
import subprocess
from datetime import datetime, timezone

from .. import settings


def _allowlisted(ip: ipaddress._BaseAddress) -> str | None:
    for net in settings.csv("BLOCK_ALLOWLIST", "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"):
        try:
            if ip in ipaddress.ip_network(net, strict=False):
                return net
        except ValueError:
            continue
    return None


def block_ip(value: str, reason: str) -> dict:
    """Returns {status: ok|skipped|error, mode, commands, detail}."""
    mode = settings.env("IPTABLES_MODE", "mock").lower()
    chain = settings.env("IPTABLES_CHAIN", "SOCSHIELD-BLOCK")
    try:
        ip = ipaddress.ip_address(value)  # strict validation = no injection into argv
    except ValueError:
        return {"status": "error", "mode": mode, "commands": [], "detail": f"not an IP: {value!r}"}
    net = _allowlisted(ip)
    if net:
        return {"status": "skipped", "mode": mode, "commands": [], "detail": f"{ip} is in allowlist {net}; not blocking"}

    binary = "ip6tables" if ip.version == 6 else "iptables"
    comment = f"socshield:{reason}"[:250]
    cmds = [
        [binary, "-N", chain],                                       # create chain (ok if exists)
        [binary, "-C", "INPUT", "-j", chain],                        # hook chain into INPUT if missing
        [binary, "-I", "INPUT", "1", "-j", chain],
        [binary, "-C", chain, "-s", str(ip), "-j", "DROP"],          # idempotent rule check
        [binary, "-A", chain, "-s", str(ip), "-m", "comment", "--comment", comment, "-j", "DROP"],
    ]
    blocklist = settings.data_dir() / "blocklist.json"
    current = json.loads(blocklist.read_text(encoding="utf-8")) if blocklist.exists() else {}

    if mode != "live":
        already = str(ip) in current
        current.setdefault(str(ip), {"blocked_at": datetime.now(timezone.utc).isoformat(), "reason": reason,
                                     "chain": chain, "mode": "mock"})
        blocklist.write_text(json.dumps(current, indent=2), encoding="utf-8")
        return {"status": "ok", "mode": "mock", "commands": [" ".join(c) for c in cmds],
                "detail": f"{'already in' if already else 'added to'} mock block list ({chain}); commands recorded, not executed"}

    run = lambda c: subprocess.run(c, capture_output=True, text=True, timeout=10)  # noqa: E731
    executed = []
    try:
        run(cmds[0]); executed.append(" ".join(cmds[0]))
        if run(cmds[1]).returncode != 0:
            r = run(cmds[2]); executed.append(" ".join(cmds[2]))
            if r.returncode != 0:
                raise RuntimeError(r.stderr.strip())
        if run(cmds[3]).returncode == 0:
            return {"status": "ok", "mode": "live", "commands": executed, "detail": f"{ip} already dropped in {chain}"}
        r = run(cmds[4]); executed.append(" ".join(cmds[4]))
        if r.returncode != 0:
            raise RuntimeError(r.stderr.strip())
    except Exception as exc:
        return {"status": "error", "mode": "live", "commands": executed, "detail": f"iptables failed: {exc}"}
    current[str(ip)] = {"blocked_at": datetime.now(timezone.utc).isoformat(), "reason": reason, "chain": chain, "mode": "live"}
    blocklist.write_text(json.dumps(current, indent=2), encoding="utf-8")
    return {"status": "ok", "mode": "live", "commands": executed, "detail": f"{ip} dropped via {chain}"}


def _load() -> dict:
    p = settings.data_dir() / "blocklist.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def _save(d: dict) -> None:
    (settings.data_dir() / "blocklist.json").write_text(json.dumps(d, indent=2), encoding="utf-8")


def unblock_ip(value: str) -> dict:
    """Removes the DROP rule (live) or the mock entry. Idempotent."""
    mode = settings.env("IPTABLES_MODE", "mock").lower()
    chain = settings.env("IPTABLES_CHAIN", "SOCSHIELD-BLOCK")
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return {"status": "error", "mode": mode, "commands": [], "detail": f"not an IP: {value!r}"}
    binary = "ip6tables" if ip.version == 6 else "iptables"
    current = _load()
    cmd = [binary, "-D", chain, "-s", str(ip), "-j", "DROP"]
    if mode != "live":
        current.pop(str(ip), None)
        _save(current)
        return {"status": "ok", "mode": "mock", "commands": [" ".join(cmd)], "detail": f"removed {ip} from mock block list"}
    executed = []
    try:
        while subprocess.run([binary, "-C", chain, "-s", str(ip), "-j", "DROP"], capture_output=True, text=True, timeout=10).returncode == 0:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            executed.append(" ".join(cmd))
            if r.returncode != 0:
                raise RuntimeError(r.stderr.strip())
            if len(executed) > 10:
                break
    except Exception as exc:
        return {"status": "error", "mode": "live", "commands": executed, "detail": f"iptables failed: {exc}"}
    current.pop(str(ip), None)
    _save(current)
    return {"status": "ok", "mode": "live", "commands": executed, "detail": f"{ip} unblocked in {chain}"}


def verify_block(value: str) -> dict:
    """live: iptables -C confirms the DROP rule exists. mock: nothing is enforced, so effectiveness is unknown."""
    mode = settings.env("IPTABLES_MODE", "mock").lower()
    chain = settings.env("IPTABLES_CHAIN", "SOCSHIELD-BLOCK")
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return {"effective": False, "mode": mode, "detail": "not an IP"}
    if mode != "live":
        return {"effective": None, "mode": "mock", "detail": f"mock mode: {ip} {'is' if str(ip) in _load() else 'is not'} "
                                                           f"in the mock list; nothing is enforced"}
    binary = "ip6tables" if ip.version == 6 else "iptables"
    try:
        rule = subprocess.run([binary, "-C", chain, "-s", str(ip), "-j", "DROP"], capture_output=True, text=True, timeout=10)
        hook = subprocess.run([binary, "-C", "INPUT", "-j", chain], capture_output=True, text=True, timeout=10)
    except Exception as exc:
        return {"effective": None, "mode": "live", "detail": f"verification failed: {exc}"}
    ok = rule.returncode == 0 and hook.returncode == 0
    return {"effective": ok, "mode": "live",
            "detail": "DROP rule present and chain hooked into INPUT" if ok else
            f"rule present={rule.returncode == 0}, chain hooked={hook.returncode == 0}"}

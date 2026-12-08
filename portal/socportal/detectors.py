"""Detection rules. Each detector is a pure function of (normalized events, thresholds, org context)
-> findings. No I/O, so every rule is unit-testable and can be dry-run from the Rules page.

A finding is evidence that a rule matched; the pipeline turns findings into incidents (correlation,
scoring, playbooks). ATT&CK technique IDs are set per finding from the evidence that matched, and are
left empty when the evidence does not justify a specific technique.
"""
from __future__ import annotations

import ipaddress
import re
import statistics
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Callable
from urllib.parse import urlparse

from .events import NormalizedEvent

SEV_ORDER = ["low", "medium", "high", "critical"]


def bump(sev: str, n: int = 1) -> str:
    return SEV_ORDER[max(0, min(3, SEV_ORDER.index(sev) + n))]


@dataclass
class Finding:
    rule_id: str
    rule_version: str
    category: str
    entity: str                       # correlation entity (src ip, host, user…)
    title: str
    severity: str                     # impact-based, before asset context
    confidence: int                   # 0-100: strength of evidence
    attack_id: str                    # "" when evidence doesn't justify a technique
    attack_name: str
    tactic: str
    rationale: str
    evidence: dict[str, Any]
    events: list[NormalizedEvent]
    iocs: list[dict[str, Any]] = field(default_factory=list)
    compromise: bool = False          # evidence of successful compromise (e.g. login after brute force)
    basis: str = "rule"               # rule | heuristic | indicator

    @property
    def first_seen(self) -> datetime:
        return min(e.ts for e in self.events)

    @property
    def last_seen(self) -> datetime:
        return max(e.ts for e in self.events)

    @property
    def hosts(self) -> list[str]:
        return sorted({e.host for e in self.events if e.host})

    @property
    def users(self) -> list[str]:
        return sorted({e.user for e in self.events if e.user})


@dataclass
class OrgContext:
    ioc_blocklist: set[str] = field(default_factory=set)       # known-bad IPs/domains/URLs (local intel)
    privileged_users: set[str] = field(default_factory=set)    # admins whose sudo use is expected
    scanner_allowlist: set[str] = field(default_factory=set)   # vulnerability scanners etc.


@dataclass
class Detector:
    id: str
    name: str
    version: str
    category: str
    purpose: str
    telemetry: list[str]
    required_fields: list[str]
    optional_fields: list[str]
    defaults: dict[str, Any]
    false_positives: str
    tuning: str
    attack: list[str]
    fn: Callable[[list[NormalizedEvent], dict, OrgContext], list[Finding]]
    actions: set[str]

    def run(self, events: list[NormalizedEvent], thresholds: dict | None = None,
            ctx: OrgContext | None = None) -> list[Finding]:
        cfg = {**self.defaults, **(thresholds or {})}
        relevant = sorted((e for e in events if e.action in self.actions), key=lambda e: e.ts)
        return self.fn(relevant, cfg, ctx or OrgContext()) if relevant else []

    def describe(self) -> dict[str, Any]:
        return {k: getattr(self, k) for k in ("id", "name", "version", "category", "purpose", "telemetry",
                                               "required_fields", "optional_fields", "defaults",
                                               "false_positives", "tuning", "attack")}


def _max_window(events: list[NormalizedEvent], seconds: int) -> list[NormalizedEvent]:
    """Largest set of events falling inside any sliding window of `seconds` (two pointers)."""
    best: tuple[int, int] = (0, 0)
    j = 0
    for i in range(len(events)):
        while events[i].ts - events[j].ts > timedelta(seconds=seconds):
            j += 1
        if i - j + 1 > best[1] - best[0]:
            best = (j, i + 1)
    return events[best[0]:best[1]]


_INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
                                               "169.254.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10", "::1/128")]


def is_public(ip: str | None) -> bool:
    """True for anything outside the organisation's internal ranges (RFC1918, loopback, link-local, CGNAT, ULA).
    Documentation ranges (RFC 5737) count as external so synthetic demo traffic behaves like internet traffic."""
    try:
        a = ipaddress.ip_address(ip or "")
    except ValueError:
        return False
    return not a.is_multicast and not any(a in n for n in _INTERNAL if n.version == a.version)


PRIV_ACCOUNTS = {"root", "administrator", "admin", "sa", "oracle", "postgres"}


# =========================================================================== 1. brute force
def _brute_force(events, cfg, ctx):
    win, thr, spray = int(cfg["window_seconds"]), int(cfg["failure_threshold"]), int(cfg["spray_user_threshold"])
    by_src: dict[str, list] = defaultdict(list)
    succ: dict[str, list] = defaultdict(list)
    for e in events:
        key = e.src_ip or (f"user:{e.user}@{e.host}" if e.user else None)
        if not key:
            continue
        (by_src if e.action == "logon_failure" else succ)[key].append(e)
    out = []
    for key, fails in by_src.items():
        burst = _max_window(fails, win)
        users = {e.user for e in burst if e.user}
        if len(burst) < thr and not (len(users) >= spray and len(burst) >= spray):
            continue
        is_spray = len(users) >= spray
        after = [s for s in succ.get(key, []) if burst[0].ts <= s.ts <= burst[-1].ts + timedelta(seconds=win)
                 and (not users or s.user in users or is_spray)]
        compromise = bool(after)
        priv = bool(users & PRIV_ACCOUNTS)
        if compromise:
            sev, conf = "critical", 90
        else:
            sev = "high" if len(burst) >= thr * 3 or priv else "medium"
            conf = min(95, 55 + int(20 * min(1.0, len(burst) / (thr * 3))) + (10 if is_spray else 0))
        tid, tname = ("T1110.003", "Brute Force: Password Spraying") if is_spray else ("T1110.001", "Brute Force: Password Guessing")
        src_ip = burst[0].src_ip
        rationale = (f"{len(burst)} failed logins from {key} within {win}s (threshold {thr})"
                     + (f" against {len(users)} distinct accounts (spray threshold {spray})" if is_spray else
                        f" against {', '.join(sorted(users)[:5]) or 'unknown account'}")
                     + (f"; followed by {len(after)} SUCCESSFUL login(s) as {', '.join(sorted({a.user for a in after if a.user}))}"
                        if compromise else "; no successful login from this source in the evidence"))
        out.append(Finding(
            rule_id="SOC-BF-001", rule_version="1.1", category="brute_force", entity=key,
            title=("Password spraying" if is_spray else "Brute-force login attempts") + f" from {key}"
                  + (" followed by successful login" if compromise else ""),
            severity=sev, confidence=conf, attack_id=tid, attack_name=tname, tactic="Credential Access",
            rationale=rationale, compromise=compromise,
            evidence={"failed_attempts": len(burst), "window_seconds": win, "threshold": thr,
                      "accounts_targeted": sorted(users)[:50], "distinct_accounts": len(users),
                      "privileged_account_targeted": priv, "successful_logins_after": len(after),
                      "spray": is_spray},
            events=burst + after,
            iocs=([{"type": "ip", "value": src_ip, "role": "source"}] if src_ip else [])
                 + [{"type": "account", "value": u, "role": "account"} for u in sorted(users)[:10]]))
    return out


# =========================================================================== 2. network scan
def _port_scan(events, cfg, ctx):
    win = int(cfg["window_seconds"])
    out = []
    by_src: dict[str, list] = defaultdict(list)
    for e in events:
        if e.src_ip and e.src_ip not in ctx.scanner_allowlist and (e.dst_port or e.dst_ip):
            by_src[e.src_ip].append(e)
    for src, evs in by_src.items():
        # vertical: many ports on one target
        best_ports, best_hosts, best_events = set(), set(), []
        j = 0
        for i in range(len(evs)):
            while evs[i].ts - evs[j].ts > timedelta(seconds=win):
                j += 1
            w = evs[j:i + 1]
            ports = {(e.dst_ip, e.dst_port) for e in w if e.dst_port}
            per_host: dict = defaultdict(set)
            for e in w:
                if e.dst_port:
                    per_host[e.dst_ip].add(e.dst_port)
            top_ports = max((len(v) for v in per_host.values()), default=0)
            hosts_by_port: dict = defaultdict(set)
            for e in w:
                if e.dst_ip:
                    hosts_by_port[e.dst_port].add(e.dst_ip)
            top_hosts = max((len(v) for v in hosts_by_port.values()), default=0)
            if top_ports > len(best_ports) or top_hosts > len(best_hosts):
                best_ports = max(per_host.values(), key=len, default=set()) if per_host else set()
                best_hosts = max(hosts_by_port.values(), key=len, default=set()) if hosts_by_port else set()
                best_events = list(w)
                _ = ports
        vertical = len(best_ports) >= int(cfg["port_threshold"])
        horizontal = len(best_hosts) >= int(cfg["host_threshold"])
        if not (vertical or horizontal):
            continue
        blocked = sum(1 for e in best_events if e.action == "connection_blocked")
        kind = "port scan" if vertical else "host sweep"
        sev = "medium" if is_public(src) else "high"   # internal scanning suggests a foothold
        conf = min(95, 60 + 2 * max(len(best_ports) - int(cfg["port_threshold"]), len(best_hosts) - int(cfg["host_threshold"]), 0))
        out.append(Finding(
            rule_id="SOC-NET-001", rule_version="1.0", category="recon", entity=src,
            title=f"Network {kind} from {src}", severity=sev, confidence=conf,
            attack_id="T1046", attack_name="Network Service Discovery", tactic="Discovery",
            rationale=(f"{src} touched {len(best_ports)} distinct ports on one host and {len(best_hosts)} hosts on one port "
                       f"within {win}s (thresholds {cfg['port_threshold']} ports / {cfg['host_threshold']} hosts); "
                       f"{blocked} of {len(best_events)} connections were blocked by the firewall"
                       + ("; source is an internal address" if not is_public(src) else "")),
            evidence={"distinct_ports": sorted(p for p in best_ports if p)[:100], "distinct_hosts": sorted(h for h in best_hosts if h)[:100],
                      "connections": len(best_events), "blocked_connections": blocked, "window_seconds": win,
                      "internal_source": not is_public(src), "scan_type": "vertical" if vertical else "horizontal"},
            events=best_events, iocs=[{"type": "ip", "value": src, "role": "source"}]))
    return out


# =========================================================================== 3. phishing / malicious URL
SUSPICIOUS_TLDS = {"zip", "mov", "top", "xyz", "click", "country", "gq", "tk", "ml", "cf", "work", "rest"}
LURE_WORDS = re.compile(r"login|signin|verify|account|secure|update|password|invoice|payment|wallet|mfa|reset", re.I)


def url_features(url: str | None, domain: str | None) -> tuple[int, list[str]]:
    reasons: list[str] = []
    host = (domain or "").lower()
    if url:
        try:
            p = urlparse(url if "://" in url else f"http://{url}")
            host = (p.hostname or host).lower()
            if "@" in (p.netloc or ""):
                reasons.append("credentials/@ in URL authority")
            if LURE_WORDS.search(p.path or "") or LURE_WORDS.search(host):
                reasons.append("credential-lure keyword")
        except ValueError:
            reasons.append("malformed URL")
    if not host:
        return 0, reasons
    if re.fullmatch(r"[\d.]+", host):
        reasons.append("raw IP address as host")
    if host.startswith("xn--") or ".xn--" in host:
        reasons.append("punycode (possible homoglyph) domain")
    if host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
        reasons.append(f"high-abuse TLD .{host.rsplit('.', 1)[-1]}")
    if host.count(".") >= 4:
        reasons.append("deeply nested subdomains")
    if host.count("-") >= 3:
        reasons.append("many hyphens in domain")
    return len(reasons), reasons


def _phishing(events, cfg, ctx):
    out = []
    groups: dict[str, list] = defaultdict(list)
    for e in events:
        host = (e.domain or (urlparse(e.url if e.url and "://" in e.url else f"http://{e.url}").hostname if e.url else "") or "").lower()
        if host:
            groups[host].append(e)
    for host, evs in groups.items():
        urls = {e.url for e in evs if e.url}
        known = host in ctx.ioc_blocklist or any(u in ctx.ioc_blocklist for u in urls)
        score, reasons = max((url_features(e.url, e.domain) for e in evs), key=lambda x: x[0])
        emails = [e for e in evs if e.action == "email_received"]
        clicks = [e for e in evs if e.action in ("url_click", "http_request", "dns_query")]
        if not known and not (score >= int(cfg["heuristic_threshold"]) and emails):
            continue
        if not known and int(cfg["require_click_for_heuristic"]) and not clicks:
            continue
        if emails:
            tid, tname, tactic = "T1566.002", "Phishing: Spearphishing Link", "Initial Access"
        elif clicks:
            tid, tname, tactic = "T1204.001", "User Execution: Malicious Link", "Execution"
        else:
            tid, tname, tactic = "", "", ""
        sev = "high" if (known and clicks) else "medium" if (known or clicks) else "low"
        conf = 85 if known else min(75, 35 + 10 * score + (10 if clicks else 0))
        users = sorted({e.user for e in evs if e.user})
        out.append(Finding(
            rule_id="SOC-PHISH-001", rule_version="1.0", category="phishing", entity=host,
            title=("Known-malicious" if known else "Suspicious") + f" URL {host}" + (" clicked" if clicks else " delivered"),
            severity=sev, confidence=conf, attack_id=tid, attack_name=tname, tactic=tactic,
            basis="indicator" if known else "heuristic",
            rationale=("Domain/URL is on the organisation's indicator blocklist. " if known else
                       f"URL heuristics matched ({', '.join(reasons)}). ")
                      + f"{len(emails)} email delivery event(s), {len(clicks)} click/connection event(s)"
                      + ("." if emails or clicks else ". No email or click evidence — ATT&CK technique not assigned."),
            evidence={"domain": host, "urls": sorted(urls)[:20], "heuristics": reasons, "known_indicator": known,
                      "emails": len(emails), "clicks_or_connections": len(clicks), "recipients": users[:50],
                      "senders": sorted({e.extra.get("sender") for e in emails if e.extra.get("sender")})[:10]},
            events=evs, iocs=[{"type": "domain", "value": host, "role": "domain"}] +
                             [{"type": "url", "value": u, "role": "url"} for u in sorted(urls)[:5]]))
    return out


# =========================================================================== 4. ransomware-like
RANSOM_EXT = re.compile(r"\.(locked|encrypted|enc|crypt|crypted|cry|lock|ransom|[a-z0-9]{6,8})$", re.I)
RANSOM_NOTE = re.compile(r"(readme|how[_-]?to|restore|recover|decrypt)[^\\/]*\.(txt|html|hta)$", re.I)
RECOVERY_TAMPER = re.compile(r"vssadmin(\.exe)?\s+.*delete\s+shadows|wmic(\.exe)?\s+.*shadowcopy\s+delete|"
                             r"bcdedit(\.exe)?\s+.*recoveryenabled\s+no|wbadmin(\.exe)?\s+.*delete\s+(catalog|systemstatebackup)|"
                             r"Remove-WmiObject.*Win32_ShadowCopy", re.I)


def _ransomware(events, cfg, ctx):
    out = []
    win, thr = int(cfg["window_seconds"]), int(cfg["file_event_threshold"])
    files = defaultdict(list)
    tamper = defaultdict(list)
    for e in events:
        if e.action == "process_start" and e.command_line and RECOVERY_TAMPER.search(e.command_line):
            tamper[e.host or "unknown"].append(e)
        elif e.action in ("file_create", "file_modify", "file_rename", "file_delete"):
            files[(e.host or "unknown", e.process or "")].append(e)
    for host, evs in tamper.items():
        out.append(Finding(
            rule_id="SOC-RANSOM-002", rule_version="1.0", category="ransomware", entity=host,
            title=f"Backup/recovery tampering on {host}", severity="high", confidence=85,
            attack_id="T1490", attack_name="Inhibit System Recovery", tactic="Impact",
            rationale=f"{len(evs)} command(s) deleting shadow copies or disabling recovery: "
                      + "; ".join((e.command_line or "")[:120] for e in evs[:3]),
            evidence={"commands": [e.command_line for e in evs[:10]], "processes": sorted({e.process or "" for e in evs})},
            events=evs, iocs=[{"type": "host", "value": host, "role": "host"}]))
    for (host, proc), evs in files.items():
        burst = _max_window(evs, win)
        if len(burst) < thr:
            continue
        ext_hits = [e for e in burst if e.file_path and RANSOM_EXT.search(e.file_path) and e.action in ("file_rename", "file_create", "file_modify")]
        notes = [e for e in burst if e.file_path and RANSOM_NOTE.search(e.file_path)]
        ratio = len(ext_hits) / len(burst)
        strong = ratio >= float(cfg["extension_ratio"]) or notes
        also_tamper = host in tamper
        sev = "critical" if (strong and also_tamper) else "high" if strong else "medium"
        conf = min(95, 45 + (30 if strong else 0) + (15 if notes else 0) + (10 if also_tamper else 0))
        tid, tname = ("T1486", "Data Encrypted for Impact") if strong else ("", "")
        out.append(Finding(
            rule_id="SOC-RANSOM-001", rule_version="1.0", category="ransomware", entity=f"{host}:{proc or '?'}",
            title=("Ransomware-like" if strong else "Mass file modification") + f" activity on {host}" + (f" by {proc}" if proc else ""),
            severity=sev, confidence=conf, attack_id=tid, attack_name=tname, tactic="Impact" if strong else "",
            rationale=(f"{len(burst)} file events by {proc or 'unknown process'} within {win}s (threshold {thr}); "
                       f"{len(ext_hits)} ({ratio:.0%}) renamed/written with encryption-style extensions; "
                       f"{len(notes)} ransom-note-like file(s)" + ("; recovery tampering also seen on this host" if also_tamper else "")
                       + ("" if strong else ". Volume alone does not prove encryption — no ATT&CK technique assigned.")),
            evidence={"file_events": len(burst), "window_seconds": win, "encryption_extension_hits": len(ext_hits),
                      "ransom_notes": [e.file_path for e in notes[:5]], "sample_paths": [e.file_path for e in burst[:10]],
                      "process": proc, "recovery_tampering_on_host": also_tamper},
            events=burst, iocs=[{"type": "host", "value": host, "role": "host"}]))
    return out


# =========================================================================== 5. C2 / suspicious outbound
def _c2(events, cfg, ctx):
    out = []
    pairs = defaultdict(list)
    for e in events:
        dst = e.dst_ip or e.domain
        if not dst:
            continue
        if e.dst_ip and not is_public(e.dst_ip):
            continue
        pairs[(e.host or e.src_ip or "unknown", dst)].append(e)
    for (src, dst), evs in pairs.items():
        known = dst in ctx.ioc_blocklist
        evs.sort(key=lambda e: e.ts)
        gaps = [(b.ts - a.ts).total_seconds() for a, b in zip(evs, evs[1:])]
        beacon = False
        cv = None
        if len(evs) >= int(cfg["min_connections"]) and gaps:
            mean = statistics.mean(gaps)
            if mean >= float(cfg["min_interval_seconds"]):
                cv = statistics.pstdev(gaps) / mean if mean else 1
                beacon = cv <= float(cfg["max_jitter"])
        if not (known or beacon):
            continue
        port = evs[0].dst_port
        proto_tid = {80: "T1071.001", 443: "T1071.001", 8080: "T1071.001", 53: "T1071.004"}.get(port or -1, "T1071")
        sev = "high" if known else "medium"
        conf = 85 if known and beacon else 75 if known else min(70, 40 + int((1 - (cv or 1)) * 30))
        out.append(Finding(
            rule_id="SOC-C2-001", rule_version="1.0", category="c2", entity=f"{src}->{dst}",
            title=("Connection to known-malicious destination " if known else "Beacon-like outbound traffic to ") + dst,
            severity=sev, confidence=conf, attack_id=proto_tid,
            attack_name="Application Layer Protocol" + {"T1071.001": ": Web Protocols", "T1071.004": ": DNS"}.get(proto_tid, ""),
            tactic="Command and Control", basis="indicator" if known else "heuristic",
            rationale=(("Destination is on the indicator blocklist (confirmed by local intel). " if known else "")
                       + (f"{len(evs)} connections at a regular ~{statistics.mean(gaps):.0f}s interval "
                          f"(jitter {cv:.2f} <= {cfg['max_jitter']}) — HEURISTIC, not confirmed intel." if beacon else
                          f"{len(evs)} connection(s); timing is not periodic.")),
            evidence={"source": src, "destination": dst, "port": port, "connections": len(evs),
                      "mean_interval_seconds": round(statistics.mean(gaps), 1) if gaps else None,
                      "jitter_cv": round(cv, 3) if cv is not None else None, "known_indicator": known,
                      "basis": "indicator" if known else "heuristic",
                      "bytes_out_total": sum(e.bytes_out or 0 for e in evs)},
            events=evs, iocs=[{"type": "ip" if evs[0].dst_ip == dst else "domain", "value": dst, "role": "destination"}]))
    return out


# =========================================================================== 6. privilege escalation
PRIV_GROUP_RE = re.compile(r"^(administrators|domain admins|enterprise admins|schema admins|backup operators|sudo|wheel|admin|root)$", re.I)
SHELL_ESC = re.compile(r"(^|/)(bash|sh|zsh|su|dash)(\s|$)|\bsu\s+-|chmod\s+[0-7]*[4-7][0-7]{3}\s|chmod\s+u\+s|/etc/(sudoers|shadow|passwd)", re.I)


def _privesc(events, cfg, ctx):
    out = []
    win = int(cfg["window_seconds"])
    created = {(e.host, (e.user or "").lower()): e for e in events if e.action == "user_created"}
    for e in [x for x in events if x.action == "group_member_added" and x.target and PRIV_GROUP_RE.match(x.target)]:
        new = created.get((e.host, (e.user or "").lower()))
        fresh = bool(new and timedelta(0) <= e.ts - new.ts <= timedelta(seconds=win))
        if (e.user or "").lower() in ctx.privileged_users and not fresh:
            continue
        evs = [new, e] if fresh else [e]
        out.append(Finding(
            rule_id="SOC-PRIV-001", rule_version="1.0", category="privesc", entity=f"{e.host}:{e.user}",
            title=f"{'New account' if fresh else 'Account'} {e.user} added to privileged group {e.target} on {e.host}",
            severity="high" if fresh else "medium", confidence=80 if fresh else 60,
            attack_id="T1098", attack_name="Account Manipulation", tactic="Persistence",
            rationale=f"{e.user} was added to '{e.target}'" + (f" {int((e.ts - new.ts).total_seconds())}s after the account was created" if fresh else "")
                      + f". Not in the expected-admins list ({', '.join(sorted(ctx.privileged_users)) or 'none configured'}).",
            evidence={"account": e.user, "group": e.target, "account_created_in_window": fresh,
                      "actor": e.extra.get("actor")},
            events=evs, iocs=[{"type": "account", "value": e.user or "", "role": "account"}]))
    sudo_fail = defaultdict(list)
    for e in events:
        if e.action == "sudo_failure" and e.user:
            sudo_fail[(e.host, e.user)].append(e)
    for (host, user), evs in sudo_fail.items():
        burst = _max_window(evs, win)
        if len(burst) >= int(cfg["sudo_failure_threshold"]):
            out.append(Finding(
                rule_id="SOC-PRIV-002", rule_version="1.0", category="privesc", entity=f"{host}:{user}",
                title=f"Repeated sudo failures by {user} on {host}", severity="medium", confidence=60,
                attack_id="T1548.003", attack_name="Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
                tactic="Privilege Escalation",
                rationale=f"{len(burst)} failed sudo attempts within {win}s (threshold {cfg['sudo_failure_threshold']}).",
                evidence={"account": user, "failures": len(burst)}, events=burst,
                iocs=[{"type": "account", "value": user, "role": "account"}]))
    for e in events:
        if e.action == "sudo" and e.user and e.user.lower() not in ctx.privileged_users and e.command_line and SHELL_ESC.search(e.command_line):
            out.append(Finding(
                rule_id="SOC-PRIV-003", rule_version="1.0", category="privesc", entity=f"{e.host}:{e.user}",
                title=f"Unexpected root shell / sensitive sudo by {e.user} on {e.host}", severity="medium", confidence=55,
                attack_id="T1548.003", attack_name="Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
                tactic="Privilege Escalation",
                rationale=f"{e.user} (not an expected admin) ran: {e.command_line[:150]}",
                evidence={"account": e.user, "command": e.command_line, "run_as": e.target}, events=[e],
                iocs=[{"type": "account", "value": e.user, "role": "account"}]))
    return out


# =========================================================================== 7. persistence
SUSP_PATH = re.compile(r"\\(temp|tmp|appdata|users\\public|programdata|downloads)\\|^/(tmp|dev/shm|var/tmp)/|/\.\w+/", re.I)
LOLBIN = re.compile(r"powershell(\.exe)?\s+.*(-enc|-e\s|-encodedcommand|iex|downloadstring|frombase64)|mshta|rundll32|regsvr32\s+/s|"
                    r"wscript|cscript|certutil\s+.*-urlcache|bitsadmin|curl\s+[^|]*\|\s*(ba)?sh|wget\s+[^|]*\|\s*(ba)?sh|nc\s+-e|/dev/tcp/", re.I)


def _persistence(events, cfg, ctx):
    out = []
    for e in events:
        blob = " ".join(x for x in (e.command_line, e.file_path, e.target) if x)
        sus = []
        if SUSP_PATH.search(blob):
            sus.append("runs from a user-writable/temp location")
        if LOLBIN.search(blob):
            sus.append("uses a script host / LOLBin / download-and-execute pattern")
        if not sus and not int(cfg["report_all_new_persistence"]):
            continue
        platform = e.extra.get("platform") or e.os or ""
        if e.action == "registry_run_key":
            tid, tname = "T1547.001", "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder"
        elif e.action == "service_installed":
            tid, tname = ("T1543.002", "Create or Modify System Process: Systemd Service") if platform == "systemd" else \
                ("T1543.003", "Create or Modify System Process: Windows Service")
        else:
            tid, tname = ("T1053.003", "Scheduled Task/Job: Cron") if platform == "cron" else ("T1053.005", "Scheduled Task/Job: Scheduled Task")
        kind = e.action.replace("_", " ")
        out.append(Finding(
            rule_id="SOC-PERS-001", rule_version="1.0", category="persistence", entity=f"{e.host}:{e.target or e.file_path}",
            title=f"{'Suspicious ' if sus else 'New '}{kind} on {e.host}: {(e.target or e.file_path or '')[:60]}",
            severity="high" if len(sus) >= 2 else "medium" if sus else "low", confidence=min(90, 40 + 25 * len(sus)),
            attack_id=tid, attack_name=tname, tactic="Persistence",
            rationale=f"New {kind} '{e.target or e.file_path}' with command '{(e.command_line or '-')[:150]}'"
                      + (f": {'; '.join(sus)}." if sus else ". No suspicious traits; reported because report_all_new_persistence=1."),
            evidence={"mechanism": e.action, "name": e.target, "command": e.command_line, "path": e.file_path,
                      "traits": sus, "platform": platform}, events=[e],
            iocs=[{"type": "host", "value": e.host or "", "role": "host"}]))
    return out


DETECTORS: dict[str, Detector] = {d.id: d for d in [
    Detector("SOC-BF-001", "Brute force & password spraying", "1.1", "brute_force",
             "Repeated failed authentications from one source (guessing) or across many accounts (spraying); escalates when a success follows.",
             ["Linux auth.log/secure (sshd)", "Windows Security 4625/4624", "Wazuh authentication alerts", "any JSON/CSV auth log"],
             ["ts", "action=logon_failure", "src_ip or user"], ["user", "host", "logon_success events"],
             {"window_seconds": 300, "failure_threshold": 10, "spray_user_threshold": 5},
             "NAT/VPN egress shared by many users; misconfigured service accounts retrying stale passwords; vulnerability scanners.",
             "Raise failure_threshold on internet-facing SSH; add scanner IPs to the scanner allowlist; shorten window for slow-and-low detection trade-off.",
             ["T1110.001", "T1110.003"], _brute_force, {"logon_failure", "logon_success"}),
    Detector("SOC-NET-001", "Port scan & host sweep", "1.0", "recon",
             "Many destination ports on one host (vertical) or one port across many hosts (horizontal) from one source.",
             ["iptables/nftables kernel log", "Windows Filtering Platform 5156/5157", "Sysmon 3", "firewall/flow JSON or CSV"],
             ["ts", "src_ip", "dst_port or dst_ip"], ["dst_ip", "action=connection_blocked"],
             {"window_seconds": 60, "port_threshold": 15, "host_threshold": 10},
             "Authorised vulnerability scanners, monitoring systems, service discovery (mDNS/SSDP), busy load balancers.",
             "List scanners in Settings → scanner allowlist; raise thresholds for noisy segments.",
             ["T1046"], _port_scan, {"connection", "connection_blocked"}),
    Detector("SOC-PHISH-001", "Phishing & malicious URL", "1.0", "phishing",
             "URLs from email, proxy, DNS or click logs that match the indicator blocklist, or strong URL heuristics delivered by email.",
             ["mail gateway logs (JSON/CSV with url)", "proxy/web logs", "DNS query logs", "Sysmon 22"],
             ["ts", "url or domain"], ["action=email_received|url_click|http_request|dns_query", "user", "sender"],
             {"heuristic_threshold": 2, "require_click_for_heuristic": 0},
             "Marketing links with tracking redirects, new-TLD legitimate sites, internal raw-IP links.",
             "Raise heuristic_threshold or set require_click_for_heuristic=1; keep the indicator blocklist current.",
             ["T1566.002", "T1204.001"], _phishing, {"email_received", "url_click", "http_request", "dns_query"}),
    Detector("SOC-RANSOM-001", "Ransomware-like file activity & recovery tampering", "1.0", "ransomware",
             "Bursts of file writes/renames by one process with encryption-style extensions or ransom notes; shadow-copy deletion.",
             ["Sysmon 1/2/11/23/26", "Windows 4688 with command line", "EDR/file-integrity JSON"],
             ["ts", "host", "file_path (file events) or command_line (process events)"], ["process"],
             {"window_seconds": 60, "file_event_threshold": 100, "extension_ratio": 0.5},
             "Backup jobs, compilers, package managers, sync clients (OneDrive/Dropbox) and archive extraction.",
             "Raise file_event_threshold for build servers; exclude known backup processes upstream.",
             ["T1486", "T1490"], _ransomware, {"file_create", "file_modify", "file_rename", "file_delete", "process_start"}),
    Detector("SOC-C2-001", "Beaconing & known-bad outbound", "1.0", "c2",
             "Regular-interval outbound connections (heuristic) or connections to destinations on the indicator blocklist.",
             ["firewall/flow logs", "Sysmon 3", "proxy logs", "DNS logs"],
             ["ts", "dst_ip or domain", "host or src_ip"], ["dst_port", "bytes_out"],
             {"min_connections": 8, "min_interval_seconds": 10, "max_jitter": 0.15},
             "Update checkers, telemetry agents, NTP, monitoring heartbeats — all beacon by design.",
             "Raise min_interval_seconds; add known-good destinations to the upstream exclusion list.",
             ["T1071", "T1071.001", "T1071.004"], _c2, {"connection", "http_request", "dns_query"}),
    Detector("SOC-PRIV-001", "Privilege escalation & suspicious admin activity", "1.0", "privesc",
             "Accounts added to privileged groups (esp. right after creation), sudo failure bursts, unexpected root shells.",
             ["Linux auth.log (useradd/usermod/sudo)", "Windows Security 4720/4728/4732/4756"],
             ["ts", "host", "user"], ["target (group)", "command_line"],
             {"window_seconds": 600, "sudo_failure_threshold": 3},
             "Legitimate onboarding by IT, configuration management (Ansible/Puppet) running as admin.",
             "List expected admins in Settings → privileged users; their routine sudo is ignored.",
             ["T1098", "T1548.003"], _privesc, {"user_created", "group_member_added", "sudo", "sudo_failure"}),
    Detector("SOC-PERS-001", "Suspicious persistence", "1.0", "persistence",
             "New services, scheduled tasks/cron jobs, Run keys or startup items that execute from temp paths or via LOLBins.",
             ["Windows System 7045 / Security 4697, 4698", "Sysmon 12/13/11 (Run keys, Startup folder)", "systemd/cron syslog"],
             ["ts", "host", "target or file_path"], ["command_line"],
             {"report_all_new_persistence": 0},
             "Software installers and updaters create services and tasks constantly.",
             "Keep report_all_new_persistence=0 to alert only on suspicious traits; set 1 during an investigation.",
             ["T1547.001", "T1543.002", "T1543.003", "T1053.003", "T1053.005"], _persistence,
             {"service_installed", "scheduled_task_created", "registry_run_key"}),
]}

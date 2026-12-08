"""Log parsers: raw records -> NormalizedEvent.

Supported formats
  linux_syslog   /var/log/auth.log, secure, syslog, kern.log (sshd, sudo, useradd/usermod, iptables, cron, systemd)
  windows_json   Windows Security / System / Sysmon events as JSON (Get-WinEvent | ConvertTo-Json, or the Sentinel Core agent)
  wazuh_json     Wazuh alerts (alerts.json lines, or the payload of the Wazuh `shuffle` integration)
  json / jsonl   generic JSON objects (ECS-style or flat keys; field aliases below)
  csv            header row + records; same field aliases as JSON

Parsing never executes, evaluates or follows anything inside a record. Malformed records are counted and
reported with a truncated sample; they never abort an import.
"""
from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable
from urllib.parse import urlparse
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .events import NormalizedEvent

PARSER_VERSION = "1.0"
FORMATS = ("auto", "linux_syslog", "windows_json", "wazuh_json", "json", "jsonl", "csv")


@dataclass
class ParseResult:
    events: list[NormalizedEvent] = field(default_factory=list)
    errors: list[dict[str, Any]] = field(default_factory=list)
    total: int = 0

    @property
    def failed(self) -> int:
        return len(self.errors)


@dataclass
class Detection:
    format: str
    confidence: float
    reason: str

    @property
    def uncertain(self) -> bool:
        return self.confidence < 0.6


# --------------------------------------------------------------------------- time helpers
def _zone(tz: str | None):
    try:
        return ZoneInfo(tz) if tz and tz.upper() != "UTC" else timezone.utc
    except (ZoneInfoNotFoundError, ValueError):
        return timezone.utc


SYSLOG_TS = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s(?P<time>\d{2}:\d{2}:\d{2})")


def parse_timestamp(value: Any, tz: str | None = None, ref: datetime | None = None) -> datetime | None:
    """ISO-8601, epoch seconds/ms, Windows /Date(ms)/, 'YYYY-mm-dd HH:MM:SS', or syslog 'Mon dd HH:MM:SS'.
    Naive timestamps are interpreted in `tz` (default UTC). Result is always UTC."""
    if value is None or value == "":
        return None
    zone = _zone(tz)
    if isinstance(value, (int, float)) or (isinstance(value, str) and re.fullmatch(r"\d{10}(\.\d+)?|\d{13}", value.strip())):
        v = float(value)
        if v > 1e12:
            v /= 1000
        return datetime.fromtimestamp(v, tz=timezone.utc)
    s = str(value).strip()
    m = re.match(r"/Date\((\d+)\)/", s)
    if m:
        return datetime.fromtimestamp(int(m.group(1)) / 1000, tz=timezone.utc)
    m = SYSLOG_TS.match(s)
    if m:
        ref = ref or datetime.now(timezone.utc)
        try:
            dt = datetime.strptime(f"{ref.year} {m['mon']} {m['day']} {m['time']}", "%Y %b %d %H:%M:%S").replace(tzinfo=zone)
        except ValueError:
            return None
        if dt.astimezone(timezone.utc) > ref + timedelta(days=2):   # syslog has no year: Dec logs read in Jan
            dt = dt.replace(year=ref.year - 1)
        return dt.astimezone(timezone.utc)
    s2 = s.replace("Z", "+00:00")
    s2 = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s2)            # +0000 -> +00:00
    s2 = re.sub(r"(\.\d{6})\d+", r"\1", s2)                       # trim >6 fractional digits (Windows)
    for candidate in (s2, s2.replace(" ", "T", 1)):
        try:
            dt = datetime.fromisoformat(candidate)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=zone)
            return dt.astimezone(timezone.utc)
        except ValueError:
            continue
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%m/%d/%Y %H:%M:%S", "%d-%m-%Y %H:%M:%S", "%Y/%m/%d %H:%M:%S"):
        try:
            dt = datetime.strptime(s, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=zone)
            return dt.astimezone(timezone.utc)
        except ValueError:
            continue
    return None


def _int(v) -> int | None:
    try:
        return int(str(v).strip()) if v not in (None, "", "-") else None
    except ValueError:
        return None


IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]+:[0-9a-fA-F:]*$")


def _ip(v) -> str | None:
    if v in (None, "", "-", "::1" if False else None):
        return None
    s = str(v).strip().strip("[]")
    if s.startswith("::ffff:"):
        s = s[7:]
    return s if IP_RE.match(s) and s not in ("-", "::") else None


def _mk(base: dict, **kw) -> NormalizedEvent:
    return NormalizedEvent(**{**base, **kw})


# --------------------------------------------------------------------------- linux syslog
SYSLOG_LINE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    r"\s+(?P<host>\S+)\s+(?P<prog>[\w\-./()]+?)(?:\[(?P<pid>\d+)\])?:\s(?P<msg>.*)$")

SSH_FAIL = re.compile(r"Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")
SSH_INVALID = re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>\S+)(?: port (?P<port>\d+))?")
SSH_OK = re.compile(r"Accepted (?P<method>password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")
PAM_FAIL = re.compile(r"authentication failure;.*?rhost=(?P<ip>\S*)(?:\s+user=(?P<user>\S+))?")
SUDO_CMD = re.compile(r"^\s*(?P<user>\S+) : (?:(?P<fails>\d+) incorrect password attempts? ; )?.*?USER=(?P<runas>\S+) ; COMMAND=(?P<cmd>.*)$")
USERADD = re.compile(r"new user: name=(?P<user>[^,\s]+)")
GROUPADD = re.compile(r"(?:add '(?P<u1>[^']+)' to (?:shadow )?group '(?P<g1>[^']+)'|user (?P<u2>\S+) added by \S+ to group (?P<g2>\S+)|members of group (?P<g3>\S+) set by \S+ to (?P<u3>\S+))")
KERNEL_FW = re.compile(r"(?P<prefix>[\w\-:\[\] ]*?)\s*IN=\S*.*?SRC=(?P<src>\S+) DST=(?P<dst>\S+).*?PROTO=(?P<proto>\w+)(?:.*?SPT=(?P<spt>\d+))?(?:.*?DPT=(?P<dpt>\d+))?")
SYSTEMD_ENABLE = re.compile(r"Created symlink (?P<link>\S+) (?:→|->) (?P<target>\S+)")
CRON_EDIT = re.compile(r"\((?P<user>[^)]+)\) (?:REPLACE|BEGIN EDIT|END EDIT) \((?P<owner>[^)]+)\)")


def parse_syslog_line(line: str, tz: str | None = None, ref: datetime | None = None) -> NormalizedEvent | None:
    m = SYSLOG_LINE.match(line.strip())
    if not m:
        return None
    ts = parse_timestamp(m["ts"], tz, ref)
    if not ts:
        return None
    prog, msg = m["prog"].lower(), m["msg"]
    base = dict(ts=ts, original_ts=m["ts"], timezone=tz or "UTC", source_type="linux_auth", host=m["host"],
                os="linux", process=prog, message=msg[:500], raw=line.rstrip("\n"),
                parser="linux_syslog", parser_version=PARSER_VERSION)
    if prog.startswith("sshd"):
        if (x := SSH_FAIL.search(msg)) or (x := SSH_INVALID.search(msg)):
            return _mk(base, action="logon_failure", outcome="failure", user=x["user"] or None,
                                   src_ip=_ip(x["ip"]), src_port=_int(x.groupdict().get("port")), dst_port=22, protocol="ssh")
        if x := SSH_OK.search(msg):
            return _mk(base, action="logon_success", outcome="success", user=x["user"],
                                   src_ip=_ip(x["ip"]), src_port=_int(x["port"]), dst_port=22, protocol="ssh",
                                   extra={"method": x["method"]})
        if x := PAM_FAIL.search(msg):
            return _mk(base, action="logon_failure", outcome="failure", user=x["user"],
                                   src_ip=_ip(x["ip"]), dst_port=22, protocol="ssh")
    if prog == "sudo":
        if "authentication failure" in msg or "incorrect password attempt" in msg:
            u = re.search(r"(?:user=|^\s*)(?P<u>[\w.\-]+)", msg)
            return _mk(base, action="sudo_failure", outcome="failure", user=u["u"] if u else None)
        if x := SUDO_CMD.search(msg):
            return _mk(base, action="sudo", outcome="success", user=x["user"], command_line=x["cmd"][:1000],
                                   target=x["runas"])
    if prog in ("useradd", "adduser") and (x := USERADD.search(msg)):
        return _mk(base, action="user_created", outcome="success", user=x["user"])
    if prog in ("usermod", "gpasswd", "groupmod") and (x := GROUPADD.search(msg)):
        user = x["u1"] or x["u2"] or x["u3"]
        group = x["g1"] or x["g2"] or x["g3"]
        return _mk(base, action="group_member_added", outcome="success", user=user, target=group)
    if prog == "kernel" and (x := KERNEL_FW.search(msg)):
        blocked = any(w in (x["prefix"] or "").upper() for w in ("DROP", "BLOCK", "REJECT", "DENY"))
        return _mk(base, source_type="firewall", category="network",
                               action="connection_blocked" if blocked else "connection",
                               outcome="failure" if blocked else "unknown",
                               src_ip=_ip(x["src"]), dst_ip=_ip(x["dst"]), protocol=x["proto"].lower(),
                               src_port=_int(x["spt"]), dst_port=_int(x["dpt"]))
    if prog.startswith("systemd") and (x := SYSTEMD_ENABLE.search(msg)) and x["target"].endswith((".service", ".timer")):
        return _mk(base, action="service_installed", outcome="success", target=x["target"],
                               file_path=x["target"], extra={"link": x["link"], "platform": "systemd"})
    if prog in ("crontab", "cron") and (x := CRON_EDIT.search(msg)):
        return _mk(base, action="scheduled_task_created", outcome="success", user=x["owner"],
                               target=f"crontab:{x['owner']}", extra={"platform": "cron"})
    return _mk(base, action="other")


# --------------------------------------------------------------------------- windows events
PRIV_GROUPS = {"administrators", "domain admins", "enterprise admins", "schema admins", "backup operators",
               "remote desktop users", "sudo", "wheel", "admin", "root"}


def _flat(d: dict, prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in d.items():
        key = f"{prefix}{k}"
        if isinstance(v, dict):
            out.update(_flat(v, key + "."))
        else:
            out[key] = v
    return out


def _windows_eventdata(rec: dict) -> dict:
    ed = rec.get("EventData") or rec.get("event_data") or rec.get("Properties") or {}
    if isinstance(ed, list):   # [{"Name":..,"#text":..}] or ["v1","v2"]
        if ed and isinstance(ed[0], dict) and "Name" in ed[0]:
            ed = {x.get("Name"): x.get("#text", x.get("Value")) for x in ed}
        else:
            ed = {}
    if isinstance(ed, dict) and "Data" in ed and isinstance(ed["Data"], list):
        ed = {x.get("@Name", x.get("Name")): x.get("#text", x.get("Value")) for x in ed["Data"] if isinstance(x, dict)}
    return ed if isinstance(ed, dict) else {}


def is_windows_event(rec: dict) -> bool:
    return any(k in rec for k in ("EventID", "EventId", "Id", "event_id")) and \
        any(k in rec for k in ("TimeCreated", "TimeGenerated", "Computer", "MachineName", "EventData", "Channel", "ProviderName"))


def parse_windows_event(rec: dict, tz: str | None = None) -> NormalizedEvent | None:
    eid = _int(rec.get("EventID") or rec.get("EventId") or rec.get("Id") or rec.get("event_id"))
    ts = parse_timestamp(rec.get("TimeCreated") or rec.get("TimeGenerated") or rec.get("@timestamp") or rec.get("timestamp"), tz)
    if eid is None or ts is None:
        return None
    d = _windows_eventdata(rec)
    provider = str(rec.get("ProviderName") or rec.get("Provider") or rec.get("Channel") or "")
    sysmon = "sysmon" in provider.lower()
    host = rec.get("Computer") or rec.get("MachineName") or rec.get("Hostname")
    base = dict(ts=ts, original_ts=str(rec.get("TimeCreated") or rec.get("TimeGenerated")), timezone=tz or "UTC",
                source_type="sysmon" if sysmon else "windows_security", host=host, os="windows",
                raw=json.dumps(rec, default=str)[:4096], parser="windows_json", parser_version=PARSER_VERSION,
                message=str(rec.get("Message", ""))[:500] or None, extra={"event_id": eid, "provider": provider})
    g = lambda *ks: next((d[k] for k in ks if d.get(k) not in (None, "", "-")), None)  # noqa: E731
    if sysmon:
        if eid == 1:
            return _mk(base, action="process_start", outcome="success", process=g("Image"),
                                   command_line=g("CommandLine"), parent_process=g("ParentImage"), user=g("User"))
        if eid == 3:
            return _mk(base, action="connection", process=g("Image"), user=g("User"),
                                   src_ip=_ip(g("SourceIp")), dst_ip=_ip(g("DestinationIp")),
                                   src_port=_int(g("SourcePort")), dst_port=_int(g("DestinationPort")),
                                   protocol=(g("Protocol") or "").lower() or None, domain=g("DestinationHostname"))
        if eid in (11, 2):
            path = g("TargetFilename") or ""
            startup = "\\start menu\\programs\\startup\\" in path.lower()
            return _mk(base, action="registry_run_key" if startup else ("file_create" if eid == 11 else "file_modify"),
                                   category="persistence" if startup else "file", file_path=path, process=g("Image"),
                                   target=path if startup else None)
        if eid in (23, 26):
            return _mk(base, action="file_delete", file_path=g("TargetFilename"), process=g("Image"))
        if eid in (12, 13, 14):
            key = g("TargetObject") or ""
            run = re.search(r"\\(Run|RunOnce|RunServices|Winlogon\\(Userinit|Shell))\\?", key, re.I)
            return _mk(base, action="registry_run_key" if run else "other", target=key,
                                   command_line=g("Details"), process=g("Image"))
        if eid == 22:
            return _mk(base, action="dns_query", domain=g("QueryName"), process=g("Image"))
        return _mk(base, action="other")
    user = g("TargetUserName", "SubjectUserName")
    if eid == 4625:
        return _mk(base, action="logon_failure", outcome="failure", user=user,
                               src_ip=_ip(g("IpAddress")), src_port=_int(g("IpPort")),
                               extra={**base["extra"], "logon_type": g("LogonType"), "status": g("Status", "SubStatus")})
    if eid == 4624:
        return _mk(base, action="logon_success", outcome="success", user=user,
                               src_ip=_ip(g("IpAddress")), src_port=_int(g("IpPort")),
                               extra={**base["extra"], "logon_type": g("LogonType")})
    if eid == 4720:
        return _mk(base, action="user_created", outcome="success", user=g("TargetUserName"),
                               extra={**base["extra"], "actor": g("SubjectUserName")})
    if eid in (4728, 4732, 4756):
        member = g("MemberName") or g("MemberSid")
        if member and member.startswith("CN="):
            member = member.split(",")[0][3:]
        return _mk(base, action="group_member_added", outcome="success", user=member,
                               target=g("TargetUserName"), extra={**base["extra"], "actor": g("SubjectUserName")})
    if eid == 4672:
        return _mk(base, action="privilege_assigned", outcome="success", user=g("SubjectUserName"),
                               extra={**base["extra"], "privileges": g("PrivilegeList")})
    if eid in (7045, 4697):
        return _mk(base, action="service_installed", outcome="success", target=g("ServiceName"),
                               command_line=g("ImagePath", "ServiceFileName"), user=g("AccountName", "SubjectUserName"),
                               extra={**base["extra"], "platform": "windows"})
    if eid == 4698:
        content = g("TaskContent") or ""
        cmd = re.search(r"<Command>(.*?)</Command>.*?(?:<Arguments>(.*?)</Arguments>)?", content, re.S)
        return _mk(base, action="scheduled_task_created", outcome="success", target=g("TaskName"),
                               user=g("SubjectUserName"),
                               command_line=" ".join(x for x in (cmd.groups() if cmd else ()) if x) or None,
                               extra={**base["extra"], "platform": "windows"})
    if eid == 4688:
        return _mk(base, action="process_start", outcome="success", process=g("NewProcessName"),
                               command_line=g("CommandLine"), parent_process=g("ParentProcessName"), user=g("SubjectUserName"))
    if eid in (1102, 104):
        return _mk(base, action="log_cleared", outcome="success", user=g("SubjectUserName"))
    if eid == 5156 or eid == 5157:
        return _mk(base, action="connection_blocked" if eid == 5157 else "connection",
                               src_ip=_ip(g("SourceAddress")), dst_ip=_ip(g("DestAddress")),
                               src_port=_int(g("SourcePort")), dst_port=_int(g("DestPort")), process=g("Application"))
    return _mk(base, action="other", user=user)


# --------------------------------------------------------------------------- wazuh alerts
def is_wazuh_alert(rec: dict) -> bool:
    rec = rec.get("all_fields", rec)
    return isinstance(rec.get("rule"), dict) and ("agent" in rec or "decoder" in rec)


def parse_wazuh_alert(rec: dict, tz: str | None = None) -> list[NormalizedEvent]:
    """A Wazuh alert may summarise several log lines (frequency rules carry previous_output).
    Each underlying sshd/syslog line becomes its own event; otherwise the alert maps to one event."""
    alert = rec.get("all_fields", rec)
    agent = alert.get("agent") or {}
    rule = alert.get("rule") or {}
    data = alert.get("data") or {}
    ts = parse_timestamp(alert.get("timestamp"), tz) or datetime.now(timezone.utc)
    lines = [alert.get("full_log", "")] + (alert.get("previous_output") or "").splitlines()
    out: list[NormalizedEvent] = []
    seen_lines = set()
    for n, line in enumerate(x for x in lines if x and x.strip()):
        ev = parse_syslog_line(line, tz, ref=ts)
        if ev and ev.action != "other":
            # identical text lines (common in previous_output) are distinct attempts: keep them apart
            key = (line, n) if line in seen_lines else (line, 0)
            seen_lines.add(line)
            ev.source_type, ev.parser = "wazuh", "wazuh_json"
            ev.host = agent.get("name") or ev.host
            ev.raw = f"{line}#{key[1]}" if key[1] else line
            ev.extra.update({"wazuh_rule_id": str(rule.get("id", "")), "wazuh_level": rule.get("level"),
                             "wazuh_alert_id": alert.get("id")})
            out.append(ev)
    if out:
        return out
    groups = {g.lower() for g in rule.get("groups", [])}
    action = "logon_failure" if groups & {"authentication_failed", "authentication_failures"} else \
        "logon_success" if "authentication_success" in groups else "other"
    return [NormalizedEvent(ts=ts, original_ts=str(alert.get("timestamp")), source_type="wazuh", host=agent.get("name"),
                            user=data.get("dstuser") or data.get("srcuser"), src_ip=_ip(data.get("srcip")),
                            dst_ip=_ip(data.get("dstip")), src_port=_int(data.get("srcport")),
                            dst_port=_int(data.get("dstport")), action=action,
                            outcome="failure" if action == "logon_failure" else "success" if action == "logon_success" else "unknown",
                            message=rule.get("description"), raw=json.dumps(alert, default=str)[:4096],
                            parser="wazuh_json", parser_version=PARSER_VERSION,
                            extra={"wazuh_rule_id": str(rule.get("id", "")), "wazuh_level": rule.get("level"),
                                   "mitre": (rule.get("mitre") or {}).get("id", [])})]


# --------------------------------------------------------------------------- generic JSON / CSV
ALIASES: dict[str, tuple[str, ...]] = {
    "ts": ("@timestamp", "timestamp", "time", "ts", "datetime", "date", "eventtime", "event_time", "timecreated",
           "event.created", "logtime"),
    "host": ("host.name", "hostname", "host", "computer", "device", "agent.name", "machine", "observer.hostname"),
    "user": ("user.name", "user", "username", "account", "targetusername", "target_user", "login", "dstuser", "email.to"),
    "src_ip": ("source.ip", "src_ip", "srcip", "src", "source_ip", "client_ip", "client.ip", "ipaddress", "remote_ip", "sourceaddress"),
    "dst_ip": ("destination.ip", "dst_ip", "dstip", "dst", "dest_ip", "destination_ip", "server_ip", "destaddress"),
    "src_port": ("source.port", "src_port", "srcport", "sport", "spt", "source_port"),
    "dst_port": ("destination.port", "dst_port", "dstport", "dport", "dpt", "destination_port", "port"),
    "protocol": ("network.transport", "protocol", "proto"),
    "action": ("event.action", "action", "event_type", "eventtype", "type", "activity", "event.type", "event"),
    "outcome": ("event.outcome", "outcome", "result", "status", "disposition"),
    "process": ("process.name", "process", "image", "process.executable", "exe", "program"),
    "command_line": ("process.command_line", "command_line", "cmdline", "commandline", "command"),
    "file_path": ("file.path", "file_path", "path", "filename", "file", "targetfilename"),
    "new_path": ("file.target_path", "new_path", "renamed_to", "target_path", "destination_path"),
    "url": ("url.full", "url", "request_url", "uri", "link", "clicked_url"),
    "domain": ("dns.question.name", "domain", "query", "qname", "url.domain", "destination.domain"),
    "bytes_out": ("source.bytes", "bytes_out", "bytes_sent", "sent_bytes", "bytes"),
    "message": ("message", "msg", "description", "log", "subject", "email.subject"),
    "target": ("group", "group.name", "service", "service.name", "task", "task_name", "registry.path", "targetobject"),
    "os": ("host.os.type", "os", "platform"),
    "sender": ("email.from", "from", "sender"),
}

ACTION_MAP = [
    (re.compile(r"(fail|invalid|denied|bad).*(login|logon|auth|password)|(login|logon|auth).*(fail|invalid|denied)|4625"), "logon_failure"),
    (re.compile(r"(login|logon|auth).*(success|ok|accepted)|accepted.*(password|publickey)|^4624$|^logged_in$"), "logon_success"),
    (re.compile(r"(deny|denied|drop|block|reject).*(conn|flow|traffic|packet)?|^blocked$"), "connection_blocked"),
    (re.compile(r"conn|flow|traffic|netflow|network_connection|accept$|allow"), "connection"),
    (re.compile(r"dns|query"), "dns_query"),
    (re.compile(r"click"), "url_click"),
    (re.compile(r"email|mail|message_received|delivered"), "email_received"),
    (re.compile(r"http|web|proxy|request|browse"), "http_request"),
    (re.compile(r"rename|moved"), "file_rename"),
    (re.compile(r"file.*(create|write)|created_file|file_created"), "file_create"),
    (re.compile(r"(modif|change|write).*file|file.*(modif|change)|file_modified"), "file_modify"),
    (re.compile(r"delete|remove"), "file_delete"),
    (re.compile(r"sudo.*fail"), "sudo_failure"),
    (re.compile(r"sudo|elevat|runas"), "sudo"),
    (re.compile(r"user.*(creat|add)|account.*creat|4720"), "user_created"),
    (re.compile(r"group.*(add|member)|member.*add|473[2]|4728|4756"), "group_member_added"),
    (re.compile(r"service.*(install|creat)|7045|4697"), "service_installed"),
    (re.compile(r"(schedul|cron).*(task|job|creat|edit)|4698"), "scheduled_task_created"),
    (re.compile(r"run.?key|autorun|startup"), "registry_run_key"),
    (re.compile(r"process|exec|spawn|4688"), "process_start"),
]


def normalize_action(value: Any) -> str:
    s = str(value or "").strip().lower().replace(" ", "_")
    if not s:
        return "other"
    from .events import ACTIONS
    if s in ACTIONS:
        return s
    for rx, action in ACTION_MAP:
        if rx.search(s):
            return action
    return "other"


def normalize_outcome(value: Any, action: str) -> str:
    s = str(value or "").lower()
    if s in ("success", "succeeded", "ok", "allow", "allowed", "accepted", "true", "pass"):
        return "success"
    if s in ("failure", "failed", "fail", "deny", "denied", "blocked", "drop", "false", "rejected", "error"):
        return "failure"
    return {"logon_failure": "failure", "logon_success": "success", "connection_blocked": "failure"}.get(action, "unknown")


def _pick(flat: dict[str, Any], key: str):
    lower = {k.lower(): v for k, v in flat.items()}
    for alias in ALIASES[key]:
        v = lower.get(alias)
        if v not in (None, "", "-"):
            return v
    return None


def parse_generic_record(rec: dict, tz: str | None = None, source_type: str = "json") -> NormalizedEvent | None:
    if is_windows_event(rec):
        return parse_windows_event(rec, tz)
    flat = _flat(rec)
    ts = parse_timestamp(_pick(flat, "ts"), tz)
    if ts is None:
        return None
    action = normalize_action(_pick(flat, "action"))
    url = _pick(flat, "url")
    domain = _pick(flat, "domain")
    if url and not domain:
        try:
            domain = urlparse(str(url) if "://" in str(url) else f"http://{url}").hostname
        except ValueError:
            domain = None
    if action == "other" and url:
        action = "http_request"
    if action == "other" and _pick(flat, "dst_port") and _pick(flat, "src_ip"):
        action = "connection"
    file_path = _pick(flat, "file_path")
    new_path = _pick(flat, "new_path")
    msg = _pick(flat, "message")
    return NormalizedEvent(
        ts=ts, original_ts=str(_pick(flat, "ts")), timezone=tz or "UTC", source_type=source_type,
        host=_pick(flat, "host"), user=_pick(flat, "user"), src_ip=_ip(_pick(flat, "src_ip")), dst_ip=_ip(_pick(flat, "dst_ip")),
        src_port=_int(_pick(flat, "src_port")), dst_port=_int(_pick(flat, "dst_port")),
        protocol=(str(_pick(flat, "protocol")).lower() if _pick(flat, "protocol") else None),
        action=action, outcome=normalize_outcome(_pick(flat, "outcome"), action),
        process=_pick(flat, "process"), command_line=_pick(flat, "command_line"),
        file_path=str(new_path or file_path) if (new_path or file_path) else None,
        target=_pick(flat, "target"), url=str(url) if url else None, domain=str(domain).lower() if domain else None,
        bytes_out=_int(_pick(flat, "bytes_out")), message=str(msg)[:500] if msg else None,
        os=str(_pick(flat, "os")).lower() if _pick(flat, "os") else None,
        raw=json.dumps(rec, default=str, ensure_ascii=False)[:4096], parser=source_type, parser_version=PARSER_VERSION,
        extra={k: v for k, v in (("old_path", file_path if new_path else None), ("sender", _pick(flat, "sender"))) if v},
    )


# --------------------------------------------------------------------------- detection + dispatch
def _decode(data: bytes | str) -> str:
    if isinstance(data, str):
        return data
    for enc in ("utf-8-sig", "utf-16"):
        try:
            if enc == "utf-16" and not data[:2] in (b"\xff\xfe", b"\xfe\xff"):
                continue
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def detect_format(text: str, filename: str = "") -> Detection:
    name = filename.lower()
    lines = [x for x in text.splitlines() if x.strip()][:50]
    if not lines:
        return Detection("unknown", 0.0, "file is empty")
    head = text.lstrip()[:1]
    if head in ("[", "{"):
        obj_lines = 0
        for x in lines:
            try:
                obj_lines += isinstance(json.loads(x), dict)
            except ValueError:
                pass
        sample = None
        if obj_lines >= max(1, int(len(lines) * 0.8)):
            fmt, sample = "jsonl", json.loads(lines[0])
        else:
            try:
                doc = json.loads(text)
            except ValueError:
                return Detection("unknown", 0.2, "starts like JSON but does not parse as JSON or JSON Lines")
            fmt = "json"
            items = doc if isinstance(doc, list) else (doc.get("events") or doc.get("records") or doc.get("Records") or [doc]) if isinstance(doc, dict) else []
            sample = items[0] if items else None
        if isinstance(sample, dict) and is_wazuh_alert(sample):
            return Detection("wazuh_json", 0.95, "JSON objects with rule/agent fields (Wazuh alerts)")
        if isinstance(sample, dict) and is_windows_event(sample):
            return Detection("windows_json", 0.95, "JSON objects with EventID/TimeCreated (Windows events)")
        return Detection(fmt, 0.85, "valid JSON" + (" Lines" if fmt == "jsonl" else ""))
    syslog_hits = sum(1 for x in lines if SYSLOG_LINE.match(x))
    if syslog_hits >= max(1, int(len(lines) * 0.6)):
        return Detection("linux_syslog", round(syslog_hits / len(lines), 2), f"{syslog_hits}/{len(lines)} lines match syslog")
    if name.endswith(".csv") or ("," in lines[0] and len(lines) > 1):
        try:
            header = next(csv.reader([lines[0]]))
        except csv.Error:
            header = []
        known = {a for v in ALIASES.values() for a in v}
        hits = sum(1 for h in header if h.strip().lower() in known)
        if hits >= 2:
            return Detection("csv", 0.9, f"CSV header with {hits} recognised columns")
        if name.endswith(".csv"):
            return Detection("csv", 0.5, "CSV extension but few recognised columns; check the preview")
    if syslog_hits:
        return Detection("linux_syslog", round(syslog_hits / len(lines), 2), f"only {syslog_hits}/{len(lines)} lines match syslog")
    return Detection("unknown", 0.0, "could not recognise the format; choose one manually")


def parse_text(data: bytes | str, fmt: str = "auto", tz: str | None = None, filename: str = "",
               limit: int | None = None) -> tuple[ParseResult, Detection]:
    text = _decode(data)
    det = detect_format(text, filename)
    use = det.format if fmt in ("auto", "", None) else fmt
    res = ParseResult()

    def err(n: int, why: str, sample: str):
        res.errors.append({"record": n, "error": why, "sample": sample[:200]})

    def done() -> bool:
        return limit is not None and res.total >= limit

    if use == "unknown":
        res.errors.append({"record": 0, "error": det.reason, "sample": text[:200]})
        return res, det
    if use == "linux_syslog":
        for n, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            if done():
                break
            res.total += 1
            ev = parse_syslog_line(line, tz)
            if ev:
                res.events.append(ev)
            else:
                err(n, "line does not match syslog format", line)
        return res, det
    if use in ("json", "jsonl", "wazuh_json", "windows_json"):
        records: Iterable[tuple[int, Any]]
        stripped = text.lstrip()
        if stripped.startswith("[") or (use == "json" and stripped.startswith("{")):
            try:
                doc = json.loads(text)
                items = doc if isinstance(doc, list) else (doc.get("events") or doc.get("records") or doc.get("Records") or [doc])
                records = enumerate(items, 1)
            except ValueError as exc:
                records = []
                err(0, f"invalid JSON: {exc}", text[:200])
        else:
            def gen():
                for n, line in enumerate(text.splitlines(), 1):
                    if not line.strip():
                        continue
                    try:
                        yield n, json.loads(line)
                    except ValueError as exc:
                        yield n, exc, line
            records = gen()
        for item in records:
            if done():
                break
            n, rec = item[0], item[1]
            res.total += 1
            if isinstance(rec, Exception):
                err(n, f"invalid JSON line: {rec}", item[2])
                continue
            if not isinstance(rec, dict):
                err(n, "record is not a JSON object", json.dumps(rec)[:200])
                continue
            try:
                if is_wazuh_alert(rec):
                    evs = parse_wazuh_alert(rec, tz)
                    res.events.extend(evs)
                    continue
                ev = parse_windows_event(rec, tz) if use == "windows_json" else parse_generic_record(rec, tz, "json")
            except Exception as exc:  # defensive: one bad record never aborts an import
                err(n, f"{type(exc).__name__}: {exc}", json.dumps(rec, default=str))
                continue
            if ev:
                res.events.append(ev)
            else:
                err(n, "no usable timestamp/event id found", json.dumps(rec, default=str))
        return res, det
    if use == "csv":
        try:
            reader = csv.DictReader(io.StringIO(text))
            for n, row in enumerate(reader, 2):
                if done():
                    break
                res.total += 1
                if None in row:   # more cells than headers
                    err(n, "row has more columns than the header", json.dumps(row, default=str))
                    continue
                ev = parse_generic_record({k.strip(): (v.strip() if isinstance(v, str) else v) for k, v in row.items() if k},
                                          tz, "csv")
                if ev:
                    res.events.append(ev)
                else:
                    err(n, "no usable timestamp column", json.dumps(row))
        except csv.Error as exc:
            err(0, f"CSV error: {exc}", text[:200])
        return res, det
    res.errors.append({"record": 0, "error": f"unsupported format {use!r}", "sample": ""})
    return res, det

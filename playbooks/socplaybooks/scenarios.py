"""Benign synthetic event generators for demos and tests. They produce LOG RECORDS only (text lines or JSON),
which then travel through the real ingestion pipeline. Nothing here touches files, processes or networks
beyond posting the records to the portal. Addresses come from documentation ranges (RFC 5737) or .env."""
from __future__ import annotations

import os
import random
from datetime import datetime, timedelta, timezone


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _syslog_ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S+00:00")


def ssh_bruteforce_lines(ip: str | None = None, attempts: int | None = None, host: str | None = None,
                         user: str | None = None, success: bool = False, start: datetime | None = None) -> list[str]:
    ip = ip or os.getenv("DEMO_ATTACKER_IP", "203.0.113.42")
    n = attempts or int(os.getenv("DEMO_FAILED_ATTEMPTS", "37"))
    host = host or os.getenv("DEMO_TARGET_HOST", "homelab-srv01")
    user = user or os.getenv("DEMO_TARGET_USER", "root")
    t0 = start or (_now() - timedelta(seconds=2 * n + 5))
    lines = [f"{_syslog_ts(t0 + timedelta(seconds=2 * i))} {host} sshd[{2200 + i}]: Failed password for {user} from {ip} "
             f"port {40000 + i} ssh2" for i in range(n)]
    if success:
        lines.append(f"{_syslog_ts(t0 + timedelta(seconds=2 * n + 1))} {host} sshd[2999]: Accepted password for {user} from {ip} "
                     f"port 49999 ssh2")
    return lines


def wazuh_alert_from_lines(lines: list[str], ip: str, host: str, user: str) -> dict:
    """Wazuh frequency alert (rule 100101): full_log = last line, previous_output = earlier lines."""
    return {"timestamp": _now().strftime("%Y-%m-%dT%H:%M:%S.000+0000"), "id": f"{int(_now().timestamp())}.{random.randint(1000, 9999)}",
            "rule": {"id": "100101", "level": 12, "frequency": 8, "description": f"Sentinel Core: SSH brute force from {ip}",
                     "groups": ["syslog", "sshd", "authentication_failures", "socshield"],
                     "mitre": {"id": ["T1110.001"], "tactic": ["Credential Access"]}},
            "agent": {"id": "001", "name": host, "ip": "192.0.2.20"}, "manager": {"name": "wazuh.manager"},
            "decoder": {"name": "sshd"}, "data": {"srcip": ip, "dstuser": user},
            "full_log": lines[-1], "previous_output": "\n".join(lines[:-1]), "location": "/var/log/auth.log"}


def password_spray_lines() -> list[str]:
    t0 = _now() - timedelta(minutes=2)
    users = ["alice", "bob", "carol", "dave", "erin", "frank", "grace"]
    return [f"{_syslog_ts(t0 + timedelta(seconds=5 * i))} vpn-gw01 sshd[31{i:02d}]: Failed password for {u} from 198.51.100.77 "
            f"port {50100 + i} ssh2" for i, u in enumerate(users)]


def port_scan_lines(src: str = "198.51.100.23", dst: str = "192.0.2.10", ports: int = 40) -> list[str]:
    t0 = _now() - timedelta(seconds=30)
    return [f"{_syslog_ts(t0 + timedelta(milliseconds=500 * i))} fw01 kernel: [9{i}.1] SOCSHIELD-DROP IN=eth0 OUT= SRC={src} "
            f"DST={dst} LEN=44 PROTO=TCP SPT={61000 + i} DPT={p} WINDOW=1024 SYN"
            for i, p in enumerate(random.sample([21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1433, 1521,
                                                 2049, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 9200, 11211, 27017,
                                                 5000, 5601, 6443, 7001, 8081, 8888, 9000, 9090, 9443, 10000, 10250], ports))]


def phishing_records() -> list[dict]:
    t0 = _now() - timedelta(minutes=10)
    url = "http://secure-login.account-verify.example.top/reset/password"
    return [{"timestamp": (t0 + timedelta(seconds=i)).isoformat(), "event_type": "email_received", "user": r,
             "email.from": "it-support@payroll-notice.example.top", "subject": "Action required: verify your account",
             "url": url, "host": "mail-gw01"} for i, r in enumerate(["alice@corp.example", "bob@corp.example"])] + \
        [{"timestamp": (t0 + timedelta(minutes=3)).isoformat(), "event_type": "url_click", "user": "alice@corp.example",
          "url": url, "src_ip": "192.0.2.51", "host": "proxy01"}]


def ransomware_records(n: int = 140) -> list[dict]:
    t0 = _now() - timedelta(seconds=40)
    recs = [{"timestamp": (t0 + timedelta(milliseconds=200 * i)).isoformat(), "action": "file_rename", "host": "fin-ws07",
             "process": "C:\\Users\\Public\\upd.exe", "path": f"C:\\Shares\\Finance\\doc_{i}.xlsx",
             "new_path": f"C:\\Shares\\Finance\\doc_{i}.xlsx.locked"} for i in range(n)]
    recs.append({"timestamp": (t0 + timedelta(seconds=29)).isoformat(), "action": "file_create", "host": "fin-ws07",
                 "process": "C:\\Users\\Public\\upd.exe", "path": "C:\\Shares\\Finance\\HOW_TO_DECRYPT.txt"})
    recs.append({"timestamp": (t0 + timedelta(seconds=30)).isoformat(), "action": "process_start", "host": "fin-ws07",
                 "process": "C:\\Windows\\System32\\vssadmin.exe",
                 "command_line": "vssadmin.exe Delete Shadows /All /Quiet  (SYNTHETIC TEST RECORD - NOT EXECUTED)"})
    return recs


def c2_beacon_records(n: int = 12, interval: int = 60) -> list[dict]:
    t0 = _now() - timedelta(seconds=n * interval)
    return [{"timestamp": (t0 + timedelta(seconds=interval * i + random.choice([-1, 0, 1]))).isoformat(), "action": "connection",
             "host": "dev-ws03", "src_ip": "192.0.2.33", "dst_ip": "203.0.113.200", "dst_port": 443, "bytes_out": 512,
             "process": "C:\\Users\\dev\\AppData\\Roaming\\svc.exe"} for i in range(n)]


def privesc_lines() -> list[str]:
    t0 = _now() - timedelta(minutes=3)
    return [f"{_syslog_ts(t0)} app-srv02 useradd[5101]: new user: name=svc-backup2, UID=1007, GID=1007, home=/home/svc-backup2",
            f"{_syslog_ts(t0 + timedelta(seconds=40))} app-srv02 usermod[5120]: add 'svc-backup2' to group 'sudo'",
            f"{_syslog_ts(t0 + timedelta(seconds=90))} app-srv02 sudo:  svc-backup2 : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash"]


def persistence_records() -> list[dict]:
    t = _now() - timedelta(minutes=1)
    return [{"EventID": 7045, "TimeCreated": t.isoformat(), "Computer": "hr-ws12", "ProviderName": "Service Control Manager",
             "EventData": {"ServiceName": "WinUpdateHelper",
                           "ImagePath": "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAFMAWQBOAFQASABFAFQASQBDACkA",
                           "AccountName": "LocalSystem"}}]


def low_risk_lines() -> list[str]:
    t0 = _now() - timedelta(minutes=1)
    return [f"{_syslog_ts(t0 + timedelta(seconds=10 * i))} web02 sshd[400{i}]: Failed password for deploy from 192.0.2.80 port "
            f"{5100 + i} ssh2" for i in range(3)] + \
        [f"{_syslog_ts(t0 + timedelta(seconds=35))} web02 sshd[4010]: Accepted publickey for deploy from 192.0.2.80 port 5110 ssh2"]

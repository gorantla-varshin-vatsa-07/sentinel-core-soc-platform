import json
from datetime import datetime, timezone

import pytest

from socportal.parsers import detect_format, parse_syslog_line, parse_text, parse_timestamp, parse_wazuh_alert


def test_sshd_failure_success_and_invalid_user():
    f = parse_syslog_line("Oct 28 10:00:01 web1 sshd[1]: Failed password for invalid user admin from 203.0.113.9 port 4242 ssh2")
    assert (f.action, f.outcome, f.user, f.src_ip, f.src_port, f.host) == ("logon_failure", "failure", "admin", "203.0.113.9", 4242, "web1")
    s = parse_syslog_line("Oct 28 10:00:02 web1 sshd[1]: Accepted publickey for bob from 203.0.113.9 port 4243 ssh2")
    assert s.action == "logon_success" and s.user == "bob"
    i = parse_syslog_line("Oct 28 10:00:03 web1 sshd[1]: Invalid user oracle from 198.51.100.4 port 22")
    assert i.action == "logon_failure" and i.user == "oracle"


def test_sudo_useradd_usermod_kernel_systemd_cron():
    assert parse_syslog_line("Oct 28 10:00:03 h sudo:   alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/bash").action == "sudo"
    assert parse_syslog_line("Oct 28 10:00:03 h sudo: pam_unix(sudo:auth): authentication failure; logname= uid=1000 user=eve").action == "sudo_failure"
    assert parse_syslog_line("Oct 28 10:00:05 h useradd[9]: new user: name=bk, UID=1001").action == "user_created"
    g = parse_syslog_line("Oct 28 10:00:06 h usermod[9]: add 'bk' to group 'sudo'")
    assert g.action == "group_member_added" and g.target == "sudo" and g.user == "bk"
    k = parse_syslog_line("Oct 28 10:00:04 fw kernel: [1.2] SOCSHIELD-DROP IN=eth0 OUT= SRC=198.51.100.7 DST=10.0.0.5 LEN=60 PROTO=TCP SPT=5555 DPT=3389")
    assert (k.action, k.src_ip, k.dst_ip, k.dst_port, k.protocol) == ("connection_blocked", "198.51.100.7", "10.0.0.5", 3389, "tcp")
    sd = parse_syslog_line("Oct 28 10:00:07 h systemd[1]: Created symlink /etc/systemd/system/multi-user.target.wants/x.service → /tmp/.x/x.service.")
    assert sd is not None
    c = parse_syslog_line("Oct 28 10:00:08 h crontab[77]: (root) REPLACE (root)")
    assert c.action == "scheduled_task_created" and c.extra["platform"] == "cron"


def test_timezone_normalisation_naive_syslog():
    e = parse_syslog_line("Oct 28 10:00:00 h sshd[1]: Failed password for a from 203.0.113.1 port 1 ssh2", tz="Asia/Kolkata",
                          ref=datetime(2026, 10, 28, tzinfo=timezone.utc))
    assert e.ts == datetime(2026, 10, 28, 4, 30, tzinfo=timezone.utc) and e.timezone == "Asia/Kolkata"


@pytest.mark.parametrize("value,expected", [
    ("2026-10-28T10:00:00Z", datetime(2026, 10, 28, 10, tzinfo=timezone.utc)),
    ("2026-10-28T10:00:00.000+0000", datetime(2026, 10, 28, 10, tzinfo=timezone.utc)),
    ("2026-10-28T15:30:00+05:30", datetime(2026, 10, 28, 10, tzinfo=timezone.utc)),
    ("2026-10-28 10:00:00", datetime(2026, 10, 28, 10, tzinfo=timezone.utc)),
    (1793181600, datetime.fromtimestamp(1793181600, tz=timezone.utc)),
    ("/Date(1793181600000)/", datetime.fromtimestamp(1793181600, tz=timezone.utc)),
    ("2026-10-28T10:00:00.1234567Z", datetime(2026, 10, 28, 10, 0, 0, 123456, tzinfo=timezone.utc)),
])
def test_timestamp_formats(value, expected):
    assert parse_timestamp(value) == expected


def test_syslog_year_rollover():
    ref = datetime(2026, 1, 2, tzinfo=timezone.utc)
    assert parse_timestamp("Dec 31 23:00:00", ref=ref).year == 2025


def test_windows_security_and_sysmon_json():
    recs = [
        {"EventID": 4625, "TimeCreated": "2026-10-28T10:00:00Z", "Computer": "WS1", "EventData": {"TargetUserName": "admin", "IpAddress": "203.0.113.5", "LogonType": "10"}},
        {"EventID": 4732, "TimeCreated": "2026-10-28T10:00:01Z", "Computer": "DC1", "EventData": {"MemberName": "CN=eve,OU=x", "TargetUserName": "Administrators"}},
        {"EventID": 7045, "TimeCreated": "2026-10-28T10:00:02Z", "Computer": "WS1", "EventData": {"ServiceName": "S", "ImagePath": "C:\\Temp\\s.exe"}},
        {"EventID": 3, "TimeCreated": "2026-10-28T10:00:03Z", "Computer": "WS1", "ProviderName": "Microsoft-Windows-Sysmon",
         "EventData": {"Image": "C:\\x.exe", "SourceIp": "10.0.0.2", "DestinationIp": "203.0.113.200", "DestinationPort": "443"}},
        {"EventID": 13, "TimeCreated": "2026-10-28T10:00:04Z", "Computer": "WS1", "ProviderName": "Microsoft-Windows-Sysmon",
         "EventData": {"TargetObject": "HKU\\S-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\upd", "Details": "C:\\Users\\Public\\u.exe"}},
    ]
    res, det = parse_text("\n".join(json.dumps(r) for r in recs))
    assert det.format == "windows_json"
    acts = [e.action for e in res.events]
    assert acts == ["logon_failure", "group_member_added", "service_installed", "connection", "registry_run_key"]
    assert res.events[1].user == "eve" and res.events[1].target == "Administrators"
    assert res.events[3].source_type == "sysmon" and res.events[3].dst_port == 443


def test_wazuh_alert_expands_previous_output_into_distinct_events():
    lines = [f"2026-10-28T10:00:{i:02d}+00:00 srv sshd[1]: Failed password for root from 203.0.113.42 port {4000+i} ssh2" for i in range(12)]
    alert = {"timestamp": "2026-10-28T10:00:12.000+0000", "rule": {"id": "100101", "level": 12}, "agent": {"name": "srv"},
             "full_log": lines[-1], "previous_output": "\n".join(lines[:-1])}
    evs = parse_wazuh_alert({"all_fields": alert})
    assert len(evs) == 12 and len({e.finalize().id for e in evs}) == 12 and all(e.source_type == "wazuh" for e in evs)


def test_generic_jsonl_csv_and_json_array():
    j = '{"@timestamp":"2026-10-28T10:00:00Z","source":{"ip":"1.2.3.4"},"destination":{"ip":"5.6.7.8","port":22},"event":{"action":"connection"}}'
    res, det = parse_text(j + "\n" + j.replace("10:00:00", "10:00:01"))
    assert det.format == "jsonl" and res.events[0].dst_port == 22 and res.events[0].action == "connection"
    res, det = parse_text("timestamp,user,src_ip,action\n2026-10-28T10:00:00Z,bob,1.2.3.4,login_failed\n", filename="x.csv")
    assert det.format == "csv" and res.events[0].action == "logon_failure"
    res, det = parse_text(json.dumps([{"time": "2026-10-28T10:00:00Z", "url": "http://a.example/x", "type": "proxy"}]))
    assert det.format == "json" and res.events[0].domain == "a.example" and res.events[0].action == "http_request"


def test_malformed_records_are_reported_not_fatal():
    text = '{"timestamp":"2026-10-28T10:00:00Z","action":"login_failed","src_ip":"1.2.3.4"}\n{broken json\n{"no_time":1}\n'
    res, _ = parse_text(text, "jsonl")
    assert len(res.events) == 1 and res.failed == 2 and all("error" in e for e in res.errors)


def test_unknown_format_and_empty():
    assert detect_format("hello world\nnothing here").format == "unknown"
    assert detect_format("").format == "unknown"
    res, det = parse_text("random text without structure")
    assert det.uncertain and res.events == [] and res.errors


def test_utf16_bom_input_is_decoded():
    data = "Oct 28 10:00:01 web1 sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2\n".encode("utf-16")
    res, det = parse_text(data)
    assert det.format == "linux_syslog" and len(res.events) == 1


def test_content_is_never_executed(tmp_path):
    marker = tmp_path / "pwned"
    evil = f'{{"timestamp":"2026-10-28T10:00:00Z","action":"$(touch {marker})","command_line":"__import__(\'os\').system(\'touch {marker}\')"}}'
    res, _ = parse_text(evil, "jsonl")
    assert res.events and not marker.exists()

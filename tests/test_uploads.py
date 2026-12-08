"""Mode B: upload -> preview -> process -> events, incidents and import linkage."""
import json

import pytest

from conftest import ROOT

SAMPLES = ROOT / "tests" / "fixtures"


def upload(client, name, data, fmt="auto", tz="UTC"):
    return client.post(f"/api/imports/preview?filename={name}&format={fmt}&timezone_name={tz}", content=data,
                       headers={"Content-Type": "application/octet-stream"})


def process(client, imp, **kw):
    r = client.post(f"/api/imports/{imp}/process", json={"format": "auto", **kw})
    assert r.status_code == 200, r.text
    return client.get(f"/api/imports/{imp}").json()


@pytest.mark.parametrize("name,fmt,min_events", [
    ("auth.log", "linux_syslog", 40), ("windows_security.json", "windows_json", 14), ("events.jsonl", "jsonl", 10),
    ("firewall.csv", "csv", 20), ("wazuh_alerts.json", "wazuh_json", 12), ("notes.txt", "linux_syslog", 3),
])
def test_every_supported_format_uploads_and_processes(client, name, fmt, min_events):
    r = upload(client, name, (SAMPLES / name).read_bytes())
    assert r.status_code == 200, r.text
    p = r.json()
    assert p["detected"]["format"] == fmt and p["preview"] and p["import_id"].startswith("IMP-")
    m = process(client, p["import_id"])
    assert m["status"] == "completed" and m["new_events"] >= min_events, m


def test_auth_log_import_creates_incident_linked_to_import(client):
    p = upload(client, "auth.log", (SAMPLES / "auth.log").read_bytes()).json()
    m = process(client, p["import_id"])
    assert m["incidents_created"] >= 1 and m["incidents"]
    inc = client.get(f"/api/incidents/{m['incidents'][0]}").json()["incident"]
    assert inc["origin"] == "import" and p["import_id"] in inc["import_ids"]
    evs = client.get(f"/api/incidents/{inc['id']}/events").json()
    assert evs and all(e["import_id"] == p["import_id"] and e["origin"] == "import" for e in evs)


def test_duplicate_import_requires_force_and_dedups(client):
    data = (SAMPLES / "auth.log").read_bytes()
    first = process(client, upload(client, "auth.log", data).json()["import_id"])
    p2 = upload(client, "auth-copy.log", data).json()
    assert p2["duplicate_of"] == first["id"]
    assert client.post(f"/api/imports/{p2['import_id']}/process", json={}).status_code == 409
    m2 = process(client, p2["import_id"], force=True)
    assert m2["new_events"] == 0 and m2["duplicates"] == first["new_events"] and m2["incidents_created"] == 0


def test_oversized_upload_rejected(client):
    r = upload(client, "big.log", b"a" * (2 * 1024 * 1024 + 10))
    assert r.status_code == 413


def test_bad_extension_binary_and_empty_rejected(client):
    assert upload(client, "evil.exe", b"MZ...").status_code == 415
    assert upload(client, "x.log", b"\x00\x01\x02binary").status_code == 415
    assert upload(client, "x.log", b"   ").status_code == 400


def test_path_traversal_filename_is_neutralised(client, isolated_env):
    r = upload(client, "..%2F..%2Fetc%2Fpasswd.log", b"Oct 28 10:00:01 h sshd[1]: Failed password for a from 203.0.113.1 port 1 ssh2\n")
    assert r.status_code == 200
    assert r.json()["filename"] == "passwd.log"
    stored = list((isolated_env / "data" / "uploads").iterdir())
    assert all(f.name.startswith("IMP-") and f.suffix == ".upload" for f in stored)


def test_malformed_file_fails_safely_with_errors(client):
    r = upload(client, "broken.json", b'{"timestamp": "2026-10-28T10:00:00Z", "action": "login_failed"\n{oops\n')
    p = r.json()
    assert r.status_code == 200 and p["errors"]
    m = process(client, p["import_id"], format="jsonl")
    assert m["status"] == "completed" and m["failed"] >= 1 and m["errors"]


def test_unknown_format_reports_clear_error(client):
    p = upload(client, "mystery.txt", b"lorem ipsum dolor\nsit amet\n").json()
    assert p["detected"]["format"] == "unknown" and p["detected"]["uncertain"]
    m = process(client, p["import_id"])
    assert m["status"] == "failed" and "manually" in m["error"]


def test_manual_format_override(client):
    lines = b'{"ts":"2026-10-28T10:00:00Z","action":"login_failed","src_ip":"203.0.113.9"}\n'
    p = upload(client, "a.txt", lines, fmt="jsonl").json()
    assert p["format_used"] == "jsonl" and len(p["preview"]) == 1


def test_csv_export_neutralises_formula_injection(client, app_client):
    from conftest import ingest_records
    recs = [{"timestamp": f"2026-10-28T10:00:{i:02d}Z", "action": "login_failed", "src_ip": "203.0.113.50",
             "user": "=HYPERLINK(\"http://evil\")", "host": "+cmd"} for i in range(12)]
    ingest_records(app_client, recs, origin="live")
    csv_text = client.get("/api/incidents/export.csv").text
    assert "=HYPERLINK" in csv_text and ",=HYPERLINK" not in csv_text and "'=HYPERLINK" in csv_text.replace('"', "")

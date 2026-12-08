import json

from socplaybooks.actions import firewall


def test_mock_block_records_commands(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("IPTABLES_MODE", "mock")
    res = firewall.block_ip("185.220.101.42", "test")
    assert res["status"] == "ok" and any("-j DROP" in c for c in res["commands"])
    assert "185.220.101.42" in json.loads((tmp_path / "blocklist.json").read_text())


def test_allowlist_never_blocked(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    assert firewall.block_ip("192.168.1.50", "test")["status"] == "skipped"


def test_rejects_injection(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    assert firewall.block_ip("1.2.3.4; rm -rf /", "test")["status"] == "error"

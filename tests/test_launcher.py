"""The cross-platform launcher's .env parsing must match docker compose semantics (Windows has no Bash)."""
import importlib.util

from conftest import ROOT

spec = importlib.util.spec_from_file_location("launcher", ROOT / "scripts" / "socshield.py")
launcher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(launcher)


def test_dotenv_parsing(tmp_path):
    p = tmp_path / ".env"
    p.write_text('A=1  # comment\nB=   # only a comment\nC="#quoted value"\nD=x#y\n# full comment\nE=\n', encoding="utf-8")
    env = launcher.load_dotenv(p)
    assert env == {"A": "1", "B": "", "C": "#quoted value", "D": "x#y", "E": ""}


def test_env_example_safe_defaults():
    env = launcher.load_dotenv(ROOT / ".env.example")
    assert env["ADMIN_PASSWORD"] == "" and env["RESPONSE_ADAPTER"] == "mock" and env["IPTABLES_MODE"] == "mock"
    assert env["PLAYBOOK_DEFAULT_MODE"] == "dry_run" and env["ENRICHMENT_MODE"] == "mock" and env["SLACK_WEBHOOK_URL"] == ""
    assert env["BIND_HOST"] == "127.0.0.1"


def test_build_env_uses_local_paths(tmp_path, monkeypatch):
    monkeypatch.setattr(launcher, "ROOT", tmp_path)
    (tmp_path / ".env.example").write_text((ROOT / ".env.example").read_text(encoding="utf-8"), encoding="utf-8")
    env = launcher.build_env()
    assert env["DATA_DIR"].startswith(str(tmp_path)) and env["PLAYBOOK_RUNNER_URL"].startswith("http://127.0.0.1:")
    assert "127.0.0.1" in env["NO_PROXY"] and env["PYTHONUTF8"] == "1" and (tmp_path / ".env").exists()


def test_set_admin_password_is_explicit_and_revokes_sessions(tmp_path, monkeypatch):
    """set-admin-password changes an existing user's hash, clears lockout, ends sessions and never echoes the password."""
    import os
    saved = dict(os.environ)
    try:
        monkeypatch.setattr(launcher, "ROOT", tmp_path)
        (tmp_path / ".env.example").write_text((ROOT / ".env.example").read_text(encoding="utf-8"), encoding="utf-8")
        env = launcher.build_env()
        from socportal import security
        from socportal.db import Database
        os.environ.update({"INCIDENT_DB_PATH": env["INCIDENT_DB_PATH"], "DATA_DIR": env["DATA_DIR"], "ADMIN_PASSWORD": ""})
        db = Database(env["INCIDENT_DB_PATH"])
        security.ensure_admin(db)                                   # first run: random password file
        assert (tmp_path / "data" / "initial_admin_password.txt").exists()
        assert security.login(db, "admin", "wrong-password", "t") is None
        token, _ = security.login(db, "admin", (tmp_path / "data" / "initial_admin_password.txt").read_text().split("password: ")[1].split()[0], "t")
        pw = "DemoPassw0rdLocal"
        monkeypatch.setattr("getpass.getpass", lambda prompt="": "weak")
        assert launcher.set_admin_password(env, "admin", from_env=False) == 1    # policy enforced, nothing changed
        monkeypatch.setattr("getpass.getpass", lambda prompt="": pw)
        assert launcher.set_admin_password(env, "admin", from_env=False) == 0
        assert security.session_user(db, token) is None                         # old session revoked
        assert security.login(db, "admin", pw, "t") is not None
        assert not (tmp_path / "data" / "initial_admin_password.txt").exists()
        assert db.one("SELECT COUNT(*) n FROM users")["n"] == 1
        security.ensure_admin(db)                                               # restart does not reset it
        assert security.login(db, "admin", pw, "t") is not None
        assert launcher.set_admin_password(env, "nobody", from_env=False) == 1
    finally:
        os.environ.clear(); os.environ.update(saved)

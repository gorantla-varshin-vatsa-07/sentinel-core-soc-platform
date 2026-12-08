#!/usr/bin/env python3
"""Cross-platform Sentinel Core launcher (Windows PowerShell, macOS, Linux). No Bash required.

  python scripts/socshield.py run            start risk-engine, portal and playbook-runner (Ctrl+C stops all)
  python scripts/socshield.py demo           run + fire the SSH brute-force simulation once the stack is healthy
  python scripts/socshield.py simulate NAME  send one synthetic scenario to a running stack
  python scripts/socshield.py status         health of the three services
  python scripts/socshield.py reset --yes    delete local demo data (data/, reports/output/*.pdf, navigator layer)
  python scripts/socshield.py test           run the test suite
  python scripts/socshield.py set-admin-password [--from-env] [--username admin]
                                             set a fixed password for an existing user (prompted, never echoed;
                                             --from-env uses ADMIN_PASSWORD from .env). Run it while the stack is stopped
                                             or running; it ends that user's existing sessions.

Reads .env (created from .env.example on first run) and overrides container paths with local ones.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG_PATHS = ["risk-engine", "portal", "playbooks", "reports", "dashboards"]


def load_dotenv(path: Path) -> dict[str, str]:
    """Minimal .env parser: KEY=VALUE, quotes, and ' #' inline comments (same rules as docker compose)."""
    out: dict[str, str] = {}
    if not path.exists():
        return out
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip()
        if v[:1] in ("'", '"') and v[:1] in v[1:]:
            v = v[1:v.index(v[0], 1)]
        elif v.startswith("#"):
            v = ""                                   # KEY=   # comment  -> empty value
        else:
            v = v.split(" #", 1)[0].split("\t#", 1)[0].strip()
        out[k] = v
    return out


def build_env() -> dict[str, str]:
    env_file = ROOT / ".env"
    if not env_file.exists():
        shutil.copyfile(ROOT / ".env.example", env_file)
        print("Created .env from .env.example")
    cfg = load_dotenv(env_file)
    env = {**os.environ, **cfg}
    host = "127.0.0.1"
    pp, rp, kp = cfg.get("PORTAL_PORT", "8080"), cfg.get("RISK_ENGINE_PORT", "8081"), cfg.get("PLAYBOOK_RUNNER_PORT", "8082")
    data = ROOT / "data"
    env.update({
        "DATA_DIR": str(data), "INCIDENT_DB_PATH": str(data / "incidents.db"), "REPORTS_DIR": str(ROOT / "reports" / "output"),
        "NAVIGATOR_LAYER_PATH": str(ROOT / "dashboards" / "attack-navigator" / "socshield-layer.json"),
        "PORTAL_URL": f"http://{host}:{pp}", "RISK_ENGINE_URL": f"http://{host}:{rp}", "PLAYBOOK_RUNNER_URL": f"http://{host}:{kp}",
        "PORTAL_PUBLIC_URL": cfg.get("PORTAL_PUBLIC_URL", f"http://localhost:{pp}"),
        "PYTHONPATH": os.pathsep.join(str(ROOT / p) for p in PKG_PATHS),
        "PYTHONUTF8": "1",   # UTF-8 everywhere on Windows consoles too
        "NO_PROXY": ",".join(x for x in (os.environ.get("NO_PROXY", ""), "localhost,127.0.0.1") if x),
        "no_proxy": ",".join(x for x in (os.environ.get("no_proxy", ""), "localhost,127.0.0.1") if x),
    })
    env["_HOST"] = cfg.get("BIND_HOST", host)
    return env


def get(url: str, timeout: float = 2) -> dict | None:
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(url, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, ValueError):
        return None


def services(env):
    return [("risk-engine", "riskengine.service:app", env.get("RISK_ENGINE_PORT", "8081")),
            ("portal", "socportal.main:app", env.get("PORTAL_PORT", "8080")),
            ("playbook-runner", "socplaybooks.runner:app", env.get("PLAYBOOK_RUNNER_PORT", "8082"))]


def start(env) -> list[subprocess.Popen]:
    (ROOT / "data").mkdir(exist_ok=True)
    procs = []
    for name, app, port in services(env):
        print(f"starting {name:16s} http://{env['_HOST']}:{port}")
        procs.append(subprocess.Popen([sys.executable, "-m", "uvicorn", app, "--host", env["_HOST"], "--port", port,
                                       "--log-level", env.get("LOG_LEVEL", "info").lower()], cwd=ROOT, env=env))
    for name, _, port in services(env):
        for _ in range(120):
            if get(f"http://127.0.0.1:{port}/health"):
                break
            if any(p.poll() is not None for p in procs):
                stop(procs)
                sys.exit(f"{name} exited during startup; see the log above")
            time.sleep(0.25)
        else:
            stop(procs)
            sys.exit(f"{name} did not become healthy on port {port}")
    pw = ROOT / "data" / "initial_admin_password.txt"
    print(f"\nSentinel Core is up:  http://localhost:{env.get('PORTAL_PORT', '8080')}")
    print("Sign in as admin — password: " + (f"see {pw}" if pw.exists() else "the one from ADMIN_PASSWORD in .env or set-admin-password"))
    print("Press Ctrl+C to stop.\n")
    return procs


def stop(procs):
    for p in procs:
        if p.poll() is None:
            p.terminate()
    for p in procs:
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill()


def simulate(env, scenario: str) -> dict:
    port = env.get("PLAYBOOK_RUNNER_PORT", "8082")
    req = urllib.request.Request(f"http://127.0.0.1:{port}/simulate/{scenario}", data=b"", method="POST",
                                 headers={"X-SOCShield-Token": env.get("WEBHOOK_SHARED_SECRET", "")})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=120) as r:
        return json.loads(r.read().decode("utf-8"))


def wait_forever(procs):
    try:
        while all(p.poll() is None for p in procs):
            time.sleep(0.5)
        print("a service exited; stopping the others")
    except KeyboardInterrupt:
        print("\nstopping…")
    finally:
        stop(procs)


def set_admin_password(env: dict[str, str], username: str, from_env: bool) -> int:
    """Explicit, opt-in password change for a local user. Never runs at startup and never prints the password."""
    import getpass
    os.environ.update({k: v for k, v in env.items() if not k.startswith("_")})
    sys.path[:0] = [str(ROOT / p) for p in PKG_PATHS]
    from socportal import security
    from socportal.db import Database
    if from_env:
        pw = env.get("ADMIN_PASSWORD", "")
        if not pw:
            print("ADMIN_PASSWORD is empty in .env; set it there first or run without --from-env to be prompted.")
            return 1
    else:
        pw = getpass.getpass(f"New password for '{username}': ")
        if pw != getpass.getpass("Repeat password: "):
            print("Passwords do not match; nothing changed.")
            return 1
    if (why := security.password_problems(pw)):
        print(f"Rejected: {why}. Nothing changed.")
        return 1
    db = Database()
    row = db.one("SELECT id FROM users WHERE username=?", (username,))
    if not row:
        if db.one("SELECT id FROM users LIMIT 1"):
            print(f"No user named '{username}'. Nothing changed.")
            return 1
        os.environ["ADMIN_USERNAME"], os.environ["ADMIN_PASSWORD"] = username, pw
        security.ensure_admin(db)
        print(f"No users existed; created admin '{username}' with the chosen password.")
        return 0
    db.execute("UPDATE users SET password_hash=?, failed_logins=0, locked_until=NULL WHERE id=?", (security.hash_password(pw), row["id"]))
    db.execute("DELETE FROM sessions WHERE user_id=?", (row["id"],))
    db.audit("cli", "user.password_set", "user", username, {"source": "env" if from_env else "prompt", "sessions_revoked": True})
    stale = ROOT / "data" / "initial_admin_password.txt"
    if stale.exists():
        stale.unlink()
        print("Removed data/initial_admin_password.txt (it no longer matches).")
    print(f"Password updated for '{username}'. Existing sessions for this user were signed out.")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["run", "demo", "simulate", "status", "reset", "test", "set-admin-password"])
    ap.add_argument("scenario", nargs="?", default="ssh-bruteforce")
    ap.add_argument("--yes", action="store_true", help="confirm reset")
    ap.add_argument("--from-env", action="store_true", help="set-admin-password: use ADMIN_PASSWORD from .env")
    ap.add_argument("--username", default=None, help="set-admin-password: user to change (default ADMIN_USERNAME or admin)")
    a = ap.parse_args()
    env = build_env()
    if a.command == "set-admin-password":
        return set_admin_password(env, a.username or env.get("ADMIN_USERNAME") or "admin", a.from_env)
    if a.command == "status":
        for name, _, port in services(env):
            h = get(f"http://127.0.0.1:{port}/health")
            print(f"{name:16s} {'UP  ' + json.dumps(h) if h else 'DOWN'}")
        return 0
    if a.command == "simulate":
        print(json.dumps(simulate(env, a.scenario), indent=2))
        return 0
    if a.command == "reset":
        if not a.yes:
            print("This deletes data/ (database, uploads, outbox), generated PDFs and the navigator layer. Re-run with --yes.")
            return 1
        shutil.rmtree(ROOT / "data", ignore_errors=True)
        for f in (ROOT / "reports" / "output").glob("*.pdf"):
            f.unlink()
        (ROOT / "dashboards" / "attack-navigator" / "socshield-layer.json").unlink(missing_ok=True)
        print("Local demo data removed. Users are recreated on next start.")
        return 0
    if a.command == "test":
        return subprocess.call([sys.executable, "-m", "pytest", "-q"], cwd=ROOT, env=env)
    procs = start(env)
    if a.command == "demo":
        r = simulate(env, "ssh-bruteforce")
        print(f"demo: {r.get('stored')} events -> incidents {r.get('incidents_created')} | playbooks "
              f"{[(p['playbook_id'], p['state']) for p in r.get('playbook_runs', [])]}")
    if os.name != "nt":
        signal.signal(signal.SIGTERM, lambda *_: (stop(procs), sys.exit(0)))
    wait_forever(procs)
    return 0


if __name__ == "__main__":
    sys.exit(main())

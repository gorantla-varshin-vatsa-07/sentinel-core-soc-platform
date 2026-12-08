from conftest import ADMIN_PW, SVC, ingest_lines, login, make_user

from socplaybooks import scenarios


def test_health_and_ready_are_public(app_client):
    assert app_client.get("/health").json()["status"] == "ok"
    r = app_client.get("/health/ready").json()
    assert r["status"] == "ready" and r["schema_version"] >= 2


def test_api_requires_authentication(app_client):
    for path in ("/api/overview", "/api/incidents", "/api/rules", "/api/settings", "/api/audit"):
        assert app_client.get(path).status_code == 401


def test_login_wrong_password_and_lockout(app_client):
    for _ in range(5):
        assert app_client.post("/api/auth/login", json={"username": "admin", "password": "nope"}).status_code == 401
    # locked now, even with the right password
    assert app_client.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PW}).status_code == 401
    actions = [r["action"] for r in __import__("socportal.db", fromlist=["get_db"]).get_db().query("SELECT action FROM audit_log")]
    assert "auth.login_failed" in actions and "auth.login_locked" in actions


def test_session_cookie_flags_and_csrf(app_client):
    r = app_client.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PW})
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert app_client.put("/api/settings", json={"org_name": "x"}).status_code == 403          # no CSRF header
    assert app_client.put("/api/settings", json={"org_name": "x"}, headers={"X-CSRF-Token": "wrong"}).status_code == 403
    assert app_client.put("/api/settings", json={"org_name": "Acme"}, headers={"X-CSRF-Token": r.json()["csrf_token"]}).status_code == 200


def test_password_stored_hashed(app_client):
    from socportal.db import get_db
    h = get_db().one("SELECT password_hash FROM users WHERE username='admin'")["password_hash"]
    assert h.startswith("scrypt$") and ADMIN_PW not in h


def test_roles_viewer_analyst_admin(client, app_client):
    make_user(client, "vic", "viewer")
    make_user(client, "ann", "analyst")
    ingest_lines(app_client, scenarios.ssh_bruteforce_lines("203.0.113.42", 20))
    inc = client.get("/api/incidents").json()["items"][0]["id"]
    viewer = login(app_client, "vic", "Analyst-Passw0rd-1")
    assert viewer.get(f"/api/incidents/{inc}").status_code == 200
    assert viewer.patch(f"/api/incidents/{inc}", json={"status": "acknowledged"}).status_code == 403
    assert viewer.post("/api/imports/preview?filename=a.log", content=b"x").status_code == 403
    analyst = login(app_client, "ann", "Analyst-Passw0rd-1")
    assert analyst.patch(f"/api/incidents/{inc}", json={"status": "acknowledged"}).status_code == 200
    assert analyst.patch("/api/rules/SOC-BF-001", json={"enabled": False}).status_code == 403
    appr = analyst.get("/api/approvals").json()
    assert appr and analyst.post(f"/api/approvals/{appr[0]['id']}", json={"approve": True}).status_code == 403
    assert analyst.post("/api/users", json={"username": "zz", "password": "Xx-123456789a", "role": "admin"}).status_code == 403


def test_weak_password_rejected(client):
    assert client.post("/api/users", json={"username": "weak", "password": "alllowercase12", "role": "viewer"}).status_code == 400


def test_internal_endpoints_need_service_token(app_client):
    body = {"lines": ["x"], "format": "linux_syslog"}
    assert app_client.post("/api/internal/ingest/events", json=body).status_code == 401
    assert app_client.post("/api/internal/ingest/events", json=body, headers={"X-SOCShield-Token": "bad"}).status_code == 401
    assert app_client.post("/api/internal/ingest/events", json=body, headers=SVC).status_code == 200


def test_org_isolation(client, app_client):
    from socportal.db import get_db
    from socportal.security import hash_password
    ingest_lines(app_client, scenarios.ssh_bruteforce_lines("203.0.113.42", 20))
    inc = client.get("/api/incidents").json()["items"][0]["id"]
    db = get_db()
    db.execute("INSERT INTO orgs (id, name, created_at) VALUES (2, 'Other', datetime('now'))")
    db.execute("INSERT INTO users (org_id, username, password_hash, role, created_at) VALUES (2,'other',?, 'admin', datetime('now'))",
               (hash_password("Other-Passw0rd-1"),))
    other = login(app_client, "other", "Other-Passw0rd-1")
    assert other.get("/api/incidents").json()["total"] == 0
    assert other.get(f"/api/incidents/{inc}").status_code == 404
    assert other.get("/api/overview").json()["incidents"]["total"] == 0


def test_security_headers(app_client):
    h = app_client.get("/").headers
    assert h["x-frame-options"] == "DENY" and "default-src 'self'" in h["content-security-policy"]


def test_logout_invalidates_session(client):
    assert client.post("/api/auth/logout").status_code == 200
    assert client.get("/api/overview").status_code == 401

"""Authentication, sessions, CSRF, roles, rate limiting, collector tokens.

- Passwords: scrypt (stdlib hashlib) with per-user salt; constant-time compare.
- Sessions: random 256-bit token in an HttpOnly, SameSite=Strict cookie; only its SHA-256 is stored.
- CSRF: per-session token returned at login; every state-changing request with a session cookie must send
  it in X-CSRF-Token.
- Roles: viewer < analyst < admin. Approving disruptive actions needs a role in APPROVER_ROLES (default admin).
- Collectors and integrations authenticate with per-source bearer tokens (stored hashed), never with sessions.
- Bootstrap admin: ADMIN_USERNAME / ADMIN_PASSWORD from the environment; if no password is set, a random one
  is written once to DATA_DIR/initial_admin_password.txt (never logged).
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import os
import secrets
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException, Request

from . import settings
from .db import Database, get_db, iso

log = logging.getLogger("socshield.security")
COOKIE = "socshield_session"
ROLES = {"viewer": 0, "analyst": 1, "admin": 2}
PERMS = {
    "read": "viewer",
    "incident_write": "analyst",
    "upload": "analyst",
    "simulate": "analyst",
    "playbook_run": "analyst",
    "rules_write": "admin",
    "settings_write": "admin",
    "users_write": "admin",
    "sources_write": "admin",
    "playbook_config": "admin",
    "data_reset": "admin",
}


def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(pw.encode("utf-8"), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return f"scrypt$16384$8$1${salt.hex()}${dk.hex()}"


def verify_password(pw: str, stored: str) -> bool:
    try:
        _, n, r, p, salt, dk = stored.split("$")
        got = hashlib.scrypt(pw.encode("utf-8"), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p), dklen=len(dk) // 2)
        return hmac.compare_digest(got.hex(), dk)
    except (ValueError, TypeError):
        return False


def password_problems(pw: str) -> str | None:
    if len(pw) < 12:
        return "password must be at least 12 characters"
    if pw.lower() == pw or pw.upper() == pw or not any(c.isdigit() for c in pw):
        return "password needs upper- and lower-case letters and a digit"
    return None


def sha(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@dataclass
class User:
    id: int
    username: str
    role: str
    org_id: int
    display_name: str | None = None
    csrf: str | None = None
    via: str = "session"

    def can(self, perm: str) -> bool:
        if perm == "approve":
            return self.role in settings.approver_roles()
        return ROLES.get(self.role, -1) >= ROLES[PERMS[perm]]

    def public(self) -> dict:
        return {"id": self.id, "username": self.username, "role": self.role, "org_id": self.org_id,
                "display_name": self.display_name,
                "permissions": sorted([p for p in PERMS if self.can(p)] + (["approve"] if self.can("approve") else []))}


# ------------------------------------------------------------------ rate limiting (in-memory, per process)
class RateLimiter:
    def __init__(self):
        self.hits: dict[str, deque] = defaultdict(deque)
        self.lock = threading.Lock()

    def check(self, key: str, limit: int, per_seconds: int) -> bool:
        now = time.monotonic()
        with self.lock:
            q = self.hits[key]
            while q and now - q[0] > per_seconds:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True


limiter = RateLimiter()


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def rate_limit(request: Request, bucket: str, limit: int, per_seconds: int) -> None:
    if not limiter.check(f"{bucket}:{client_ip(request)}", limit, per_seconds):
        raise HTTPException(429, f"too many requests to {bucket}; slow down")


# ------------------------------------------------------------------ bootstrap
def ensure_admin(db: Database) -> str | None:
    """Creates the first admin if no users exist. Returns a hint (never the password) for the console."""
    if db.one("SELECT id FROM users LIMIT 1"):
        return None
    username = settings.env("ADMIN_USERNAME", "admin")
    pw = settings.env("ADMIN_PASSWORD", "")
    hint = "password from ADMIN_PASSWORD"
    if not pw:
        pw = secrets.token_urlsafe(12) + "Aa1"
        path = settings.data_dir() / "initial_admin_password.txt"
        path.write_text(f"username: {username}\npassword: {pw}\n(delete this file after your first login)\n", encoding="utf-8")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        hint = f"password written to {path}"
    db.execute("INSERT INTO users (org_id, username, password_hash, role, display_name, created_at) VALUES (1,?,?,?,?,?)",
               (username, hash_password(pw), "admin", "Administrator", iso()))
    db.audit("system", "user.bootstrap", "user", username, {"role": "admin"})
    return f"Created admin user '{username}' ({hint})"


# ------------------------------------------------------------------ sessions
def login(db: Database, username: str, password: str, ip: str) -> tuple[str, User] | None:
    row = db.one("SELECT * FROM users WHERE username=?", (username,))
    now = datetime.now(timezone.utc)
    if not row or not row["active"]:
        verify_password(password, hash_password("timing-equaliser"))
        db.audit(username or "?", "auth.login_failed", "user", username, {"reason": "unknown or inactive"}, ip)
        return None
    if row["locked_until"] and datetime.fromisoformat(row["locked_until"]) > now:
        db.audit(username, "auth.login_locked", "user", username, {}, ip)
        return None
    if not verify_password(password, row["password_hash"]):
        fails = row["failed_logins"] + 1
        lock = iso(now + timedelta(minutes=15)) if fails >= settings.env_int("LOGIN_LOCKOUT_ATTEMPTS", 5) else None
        db.execute("UPDATE users SET failed_logins=?, locked_until=? WHERE id=?", (0 if lock else fails, lock, row["id"]))
        db.audit(username, "auth.login_failed", "user", username, {"locked": bool(lock)}, ip)
        return None
    token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
    db.execute("UPDATE users SET failed_logins=0, locked_until=NULL, last_login=? WHERE id=?", (iso(), row["id"]))
    db.execute("INSERT INTO sessions (token_hash, user_id, csrf_token, created_at, expires_at, ip) VALUES (?,?,?,?,?,?)",
               (sha(token), row["id"], csrf, iso(), iso(now + timedelta(hours=settings.session_hours())), ip))
    db.audit(username, "auth.login", "user", username, {}, ip, org_id=row["org_id"])
    return token, User(row["id"], row["username"], row["role"], row["org_id"], row["display_name"], csrf)


def logout(db: Database, token: str) -> None:
    db.execute("DELETE FROM sessions WHERE token_hash=?", (sha(token),))


def session_user(db: Database, token: str | None) -> User | None:
    if not token:
        return None
    row = db.one("SELECT s.csrf_token, s.expires_at, u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?",
                 (sha(token),))
    if not row or not row["active"] or datetime.fromisoformat(row["expires_at"]) < datetime.now(timezone.utc):
        return None
    return User(row["id"], row["username"], row["role"], row["org_id"], row["display_name"], row["csrf_token"])


# ------------------------------------------------------------------ FastAPI dependencies
def current_user(request: Request) -> User:
    db = get_db()
    user = session_user(db, request.cookies.get(COOKIE))
    if not user:
        raise HTTPException(401, "authentication required")
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        sent = request.headers.get("x-csrf-token", "")
        if not user.csrf or not hmac.compare_digest(sent, user.csrf):
            raise HTTPException(403, "missing or invalid CSRF token")
    return user


def require(perm: str):
    def dep(user: User = Depends(current_user)) -> User:
        if not user.can(perm):
            raise HTTPException(403, f"your role ({user.role}) lacks permission '{perm}'")
        return user
    return dep


def require_service(request: Request) -> str:
    """Service-to-service calls (playbook runner -> portal) use the shared secret."""
    secret = settings.service_token()
    sent = request.headers.get("x-socshield-token") or request.query_params.get("token") or ""
    if not secret:
        raise HTTPException(503, "WEBHOOK_SHARED_SECRET is not configured; internal endpoints are disabled")
    if not hmac.compare_digest(sent, secret):
        raise HTTPException(401, "bad or missing service token")
    return "service"


# ------------------------------------------------------------------ collector / integration tokens
def new_source_token() -> str:
    return "sss_" + secrets.token_urlsafe(32)


def source_from_request(request: Request) -> dict:
    db = get_db()
    auth = request.headers.get("authorization", "")
    token = auth[7:].strip() if auth.lower().startswith("bearer ") else request.query_params.get("token", "")
    if not token:
        raise HTTPException(401, "missing source token (Authorization: Bearer <token>)")
    row = db.one("SELECT * FROM sources WHERE token_hash=?", (sha(token),))
    if not row:
        raise HTTPException(401, "unknown source token")
    if not row["enabled"]:
        raise HTTPException(403, "this source is disabled")
    return row

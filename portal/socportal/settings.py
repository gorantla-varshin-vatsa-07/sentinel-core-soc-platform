"""Portal configuration. Every value comes from the environment (see .env.example).

Paths default to ./data-relative locations so the portal runs on Windows, macOS and Linux
without Docker. Docker sets the container paths explicitly through .env.
"""
from __future__ import annotations

import os
from pathlib import Path


def env(name: str, default: str = "") -> str:
    v = os.getenv(name)
    return default if v is None or v == "" else v


def env_int(name: str, default: int) -> int:
    try:
        return int(env(name, str(default)))
    except ValueError:
        return default


def env_float(name: str, default: float) -> float:
    try:
        return float(env(name, str(default)))
    except ValueError:
        return default


def env_bool(name: str, default: bool = False) -> bool:
    return env(name, "true" if default else "false").strip().lower() in ("1", "true", "yes", "on")


def env_csv(name: str, default: str = "") -> list[str]:
    return [x.strip() for x in env(name, default).split(",") if x.strip()]


def data_dir() -> Path:
    p = Path(env("DATA_DIR", "./data"))
    p.mkdir(parents=True, exist_ok=True)
    return p


def db_path() -> Path:
    return Path(env("INCIDENT_DB_PATH", str(data_dir() / "incidents.db")))


def uploads_dir() -> Path:
    p = data_dir() / "uploads"
    p.mkdir(parents=True, exist_ok=True)
    return p


def reports_dir() -> Path:
    return Path(env("REPORTS_DIR", "./reports/output"))


def navigator_layer_path() -> Path:
    return Path(env("NAVIGATOR_LAYER_PATH", "./dashboards/attack-navigator/socshield-layer.json"))


def slack_outbox_path() -> Path:
    return data_dir() / "slack_outbox.jsonl"


def env_label() -> str:
    return env("SOCSHIELD_ENV", "demo")


def service_token() -> str:
    """Shared secret for service-to-service calls (playbook runner <-> portal)."""
    return env("WEBHOOK_SHARED_SECRET", "")


def runner_url() -> str:
    return env("PLAYBOOK_RUNNER_URL", "").rstrip("/")


def risk_engine_url() -> str:
    return env("RISK_ENGINE_URL", "").rstrip("/")


def portal_public_url() -> str:
    return env("PORTAL_PUBLIC_URL", "http://localhost:8080").rstrip("/")


# ---- ingestion ----
def max_upload_bytes() -> int:
    return env_int("MAX_UPLOAD_MB", 25) * 1024 * 1024


ALLOWED_UPLOAD_EXTENSIONS = (".log", ".txt", ".json", ".jsonl", ".csv")


def default_timezone() -> str:
    return env("LOG_DEFAULT_TIMEZONE", "UTC")


def correlation_window_seconds() -> int:
    return env_int("CORRELATION_WINDOW_SECONDS", 3600)


def heartbeat_stale_seconds() -> int:
    return env_int("COLLECTOR_STALE_SECONDS", 180)


def retention_days() -> int:
    return env_int("EVENT_RETENTION_DAYS", 30)


# ---- auth ----
def session_hours() -> int:
    return env_int("SESSION_HOURS", 12)


def cookie_secure() -> bool:
    return env_bool("SESSION_COOKIE_SECURE", False)


def approver_roles() -> list[str]:
    return env_csv("APPROVER_ROLES", "admin")


# ---- response ----
def response_adapter() -> str:
    return env("RESPONSE_ADAPTER", "mock").lower()   # mock | runner | wazuh


def playbook_default_mode() -> str:
    return env("PLAYBOOK_DEFAULT_MODE", "dry_run").lower()  # dry_run | active


def block_allowlist() -> list[str]:
    return env_csv("BLOCK_ALLOWLIST", "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16")

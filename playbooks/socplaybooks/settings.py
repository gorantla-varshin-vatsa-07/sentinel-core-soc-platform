import os
from pathlib import Path


def env(name: str, default: str = "") -> str:
    return os.getenv(name, default)


def csv(name: str, default: str = "") -> list[str]:
    return [x.strip() for x in env(name, default).split(",") if x.strip()]


def portal_url() -> str:
    return env("PORTAL_URL", "http://localhost:8080").rstrip("/")


def portal_public_url() -> str:
    return env("PORTAL_PUBLIC_URL", portal_url()).rstrip("/")


def risk_engine_url() -> str:
    return env("RISK_ENGINE_URL", "").rstrip("/")


def token_headers() -> dict:
    t = env("WEBHOOK_SHARED_SECRET")
    return {"X-SOCShield-Token": t} if t else {}


def malicious_threshold() -> int:
    return int(env("RISK_MALICIOUS_THRESHOLD", "70"))


def suspicious_threshold() -> int:
    return int(env("RISK_SUSPICIOUS_THRESHOLD", "40"))


def data_dir() -> Path:
    p = Path(env("DATA_DIR", "./data"))
    p.mkdir(parents=True, exist_ok=True)
    return p

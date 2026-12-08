"""All risk-engine knobs come from the environment (see .env.example)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field


def _f(name: str, default: str) -> float:
    return float(os.getenv(name, default))


def _i(name: str, default: str) -> int:
    return int(os.getenv(name, default))


@dataclass(frozen=True)
class RiskSettings:
    malicious_threshold: int = field(default_factory=lambda: _i("RISK_MALICIOUS_THRESHOLD", "70"))
    suspicious_threshold: int = field(default_factory=lambda: _i("RISK_SUSPICIOUS_THRESHOLD", "40"))
    weights: dict = field(default_factory=lambda: {
        "virustotal": _f("RISK_WEIGHT_VIRUSTOTAL", "0.30"),
        "abuseipdb": _f("RISK_WEIGHT_ABUSEIPDB", "0.35"),
        "urlhaus": _f("RISK_WEIGHT_URLHAUS", "0.10"),
        "wazuh": _f("RISK_WEIGHT_WAZUH", "0.25"),
    })
    wazuh_attempts_for_max: int = field(default_factory=lambda: _i("RISK_WAZUH_ATTEMPTS_FOR_MAX", "50"))


@dataclass(frozen=True)
class EnrichmentSettings:
    mode: str = field(default_factory=lambda: os.getenv("ENRICHMENT_MODE", "auto").lower())
    timeout: float = field(default_factory=lambda: _f("ENRICHMENT_TIMEOUT_SECONDS", "10"))
    virustotal_key: str = field(default_factory=lambda: os.getenv("VIRUSTOTAL_API_KEY", ""))
    virustotal_url: str = field(default_factory=lambda: os.getenv("VIRUSTOTAL_BASE_URL", "https://www.virustotal.com/api/v3"))
    abuseipdb_key: str = field(default_factory=lambda: os.getenv("ABUSEIPDB_API_KEY", ""))
    abuseipdb_url: str = field(default_factory=lambda: os.getenv("ABUSEIPDB_BASE_URL", "https://api.abuseipdb.com/api/v2"))
    abuseipdb_max_age: int = field(default_factory=lambda: _i("ABUSEIPDB_MAX_AGE_DAYS", "90"))
    urlhaus_key: str = field(default_factory=lambda: os.getenv("URLHAUS_AUTH_KEY", ""))
    urlhaus_url: str = field(default_factory=lambda: os.getenv("URLHAUS_BASE_URL", "https://urlhaus-api.abuse.ch/v1"))

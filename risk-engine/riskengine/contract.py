"""
FROZEN CONTRACT — risk engine v1.0
==================================
Every playbook depends on this schema. Do not rename or remove fields.
Additive, optional fields only, and bump CONTRACT_VERSION minor if you add one.

    input : {ioc, enrichment_results}
    output: {ioc, enrichment_results, score, verdict, reason}

    score   : int 0-100
    verdict : "malicious" (score >= RISK_MALICIOUS_THRESHOLD, default 70)
              "suspicious" (score >= RISK_SUSPICIOUS_THRESHOLD, default 40)
              "benign"     (otherwise)
JSON Schema is exported to docs/contracts/ by scripts/export_schemas.py.
"""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field

CONTRACT_VERSION = "1.1"  # 1.1: additive — EnrichmentResult.mode gains "local" and "unconfigured"


class IOCType(str, Enum):
    ip = "ip"
    domain = "domain"
    url = "url"
    hash = "hash"


class Verdict(str, Enum):
    malicious = "malicious"
    suspicious = "suspicious"
    benign = "benign"


class IOC(BaseModel):
    type: IOCType
    value: str = Field(min_length=1)


class EnrichmentResult(BaseModel):
    """One source's opinion about one IOC, normalised so the engine can weigh it."""
    source: str = Field(description="virustotal | abuseipdb | urlhaus | wazuh | <custom>")
    mode: Literal["mock", "live", "local", "unconfigured"] = "mock"
    status: Literal["ok", "error", "skipped"] = "ok"
    score_hint: int | None = Field(
        default=None, ge=0, le=100,
        description="Source-normalised maliciousness 0-100. None = no opinion (excluded from weighting).",
    )
    summary: str = ""
    data: dict[str, Any] = Field(default_factory=dict, description="Raw/trimmed source payload")
    fetched_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class RiskInput(BaseModel):
    ioc: IOC
    enrichment_results: list[EnrichmentResult] = Field(default_factory=list)


class RiskOutput(BaseModel):
    ioc: IOC
    enrichment_results: list[EnrichmentResult]
    score: int = Field(ge=0, le=100)
    verdict: Verdict
    reason: str

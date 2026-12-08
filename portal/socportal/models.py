"""
INCIDENT DATA MODEL — v1.1
==========================
Single source of truth read by the portal, the PDF generator and the dashboards.
Required by spec: id, type, severity, attack_id, status, timeline, iocs, report_path.
Everything else is optional and additive. Exported as JSON Schema to docs/contracts/.

v1.1 (additive): detection/correlation fields, confidence, lifecycle timestamps used for
MTTD/MTTR, evidence, analyst notes, assignment, closure. Statuses gain acknowledged + escalated.
v1.0 records load unchanged (all new fields have defaults).
"""
from __future__ import annotations

import secrets
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field

INCIDENT_MODEL_VERSION = "1.1"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_incident_id(now: datetime | None = None) -> str:
    now = now or utcnow()
    return f"INC-{now:%Y%m%d}-{secrets.token_hex(3).upper()}"


class Severity(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"

    @classmethod
    def from_score(cls, score: int) -> "Severity":
        if score >= 90:
            return cls.critical
        if score >= 70:
            return cls.high
        if score >= 40:
            return cls.medium
        return cls.low


class Status(str, Enum):
    new = "new"
    acknowledged = "acknowledged"
    investigating = "investigating"
    escalated = "escalated"
    contained = "contained"
    resolved = "resolved"            # closed: true positive handled
    false_positive = "false_positive"  # closed: not malicious

    @property
    def is_closed(self) -> bool:
        return self in (Status.resolved, Status.false_positive)


# Allowed analyst transitions. Closing requires a closure reason; reopening goes back to investigating.
TRANSITIONS: dict[str, set[str]] = {
    "new": {"acknowledged", "investigating", "escalated", "contained", "resolved", "false_positive"},
    "acknowledged": {"investigating", "escalated", "contained", "resolved", "false_positive"},
    "investigating": {"escalated", "contained", "resolved", "false_positive"},
    "escalated": {"investigating", "contained", "resolved", "false_positive"},
    "contained": {"investigating", "escalated", "resolved", "false_positive"},
    "resolved": {"investigating"},
    "false_positive": {"investigating"},
}


class TimelineEvent(BaseModel):
    ts: datetime = Field(default_factory=utcnow)
    step: str = Field(description="machine name, e.g. enrich, score, block, slack, report")
    actor: str = Field(default="playbook", description="playbook | wazuh | analyst | system")
    status: Literal["ok", "skipped", "error", "info"] = "ok"
    detail: str = ""
    data: dict[str, Any] = Field(default_factory=dict)


class IncidentIOC(BaseModel):
    type: str
    value: str
    score: int | None = Field(default=None, ge=0, le=100)
    verdict: str | None = None
    blocked: bool = False            # True ONLY when a response adapter confirmed enforcement
    role: str | None = None          # source | destination | url | domain | account | host


class Note(BaseModel):
    ts: datetime = Field(default_factory=utcnow)
    author: str
    text: str


class ChecklistItem(BaseModel):
    item: str
    done: bool = False
    done_by: str | None = None


class Incident(BaseModel):
    model_version: str = INCIDENT_MODEL_VERSION
    id: str = Field(default_factory=new_incident_id)
    type: str = Field(description="playbook family, e.g. ssh_bruteforce")
    title: str = ""
    severity: Severity
    attack_id: str = Field(description="MITRE ATT&CK technique, e.g. T1110 or T1110.001")
    attack_tactic: str | None = None
    status: Status = Status.new
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)
    host: str | None = None
    playbook: str | None = None
    risk_score: int | None = Field(default=None, ge=0, le=100)
    verdict: str | None = None
    risk_reason: str | None = None
    timeline: list[TimelineEvent] = Field(default_factory=list)
    iocs: list[IncidentIOC] = Field(default_factory=list)
    report_path: str | None = None
    source_alert: dict[str, Any] | None = None
    # ---- v1.1 additive ----
    org_id: int = 1
    category: str | None = None              # brute_force | phishing | ransomware | recon | c2 | privesc | persistence
    rule_id: str | None = None
    rule_version: str | None = None
    attack_name: str | None = None
    confidence: int | None = Field(default=None, ge=0, le=100)
    confidence_label: str | None = None
    severity_reason: str | None = None
    risk_factors: list[dict[str, Any]] = Field(default_factory=list)
    evidence: dict[str, Any] = Field(default_factory=dict)
    rationale: str | None = None
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    detected_at: datetime | None = None
    acknowledged_at: datetime | None = None
    contained_at: datetime | None = None
    closed_at: datetime | None = None
    hosts: list[str] = Field(default_factory=list)
    users: list[str] = Field(default_factory=list)
    event_count: int = 0
    correlation_key: str | None = None
    correlation_count: int = 1
    origin: str | None = None                # live | import | simulation
    import_ids: list[str] = Field(default_factory=list)
    source_ids: list[str] = Field(default_factory=list)
    threat_intel: list[dict[str, Any]] = Field(default_factory=list)
    assignee: str | None = None
    notes: list[Note] = Field(default_factory=list)
    checklist: list[ChecklistItem] = Field(default_factory=list)
    closure_reason: str | None = None
    outcome: str | None = None


class IncidentPatch(BaseModel):
    status: Status | None = None
    severity: Severity | None = None
    report_path: str | None = None
    add_timeline: list[TimelineEvent] = Field(default_factory=list)
    assignee: str | None = None
    closure_reason: str | None = Field(default=None, max_length=2000)
    note: str | None = Field(default=None, max_length=5000)
    checklist_index: int | None = None
    checklist_done: bool | None = None

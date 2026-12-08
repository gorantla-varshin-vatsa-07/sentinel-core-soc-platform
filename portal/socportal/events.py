"""Common normalized event model. Every ingestion path (live collector, Wazuh, upload, simulation)
produces these, and every detector consumes only these. Fields a source can't provide stay None."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

EVENT_MODEL_VERSION = "1.0"

Origin = Literal["live", "import", "simulation"]

# Controlled vocabulary for event.action (detectors key off these).
ACTIONS = {
    "logon_failure", "logon_success", "connection", "connection_blocked", "dns_query", "http_request",
    "email_received", "url_click", "file_create", "file_modify", "file_rename", "file_delete",
    "process_start", "sudo", "sudo_failure", "user_created", "group_member_added", "privilege_assigned",
    "service_installed", "scheduled_task_created", "registry_run_key", "log_cleared", "other",
}
CATEGORIES = {"authentication", "network", "dns", "web", "email", "file", "process", "iam", "persistence",
              "system", "other"}

ACTION_CATEGORY = {
    "logon_failure": "authentication", "logon_success": "authentication",
    "connection": "network", "connection_blocked": "network", "dns_query": "dns", "http_request": "web",
    "email_received": "email", "url_click": "web",
    "file_create": "file", "file_modify": "file", "file_rename": "file", "file_delete": "file",
    "process_start": "process", "sudo": "iam", "sudo_failure": "iam", "user_created": "iam",
    "group_member_added": "iam", "privilege_assigned": "iam",
    "service_installed": "persistence", "scheduled_task_created": "persistence", "registry_run_key": "persistence",
    "log_cleared": "system", "other": "other",
}


class NormalizedEvent(BaseModel):
    model_version: str = EVENT_MODEL_VERSION
    id: str = ""
    org_id: int = 1
    ts: datetime                                 # always UTC
    original_ts: str | None = None               # timestamp text as it appeared in the source
    timezone: str | None = None                  # zone applied to naive timestamps
    origin: Origin = "live"
    source_type: str = "unknown"                 # linux_auth | windows_security | sysmon | wazuh | json | csv | firewall | synthetic
    source_id: str | None = None                 # live source / collector id
    import_id: str | None = None
    host: str | None = None
    host_id: str | None = None
    os: str | None = None
    user: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str | None = None
    category: str = "other"
    action: str = "other"
    outcome: Literal["success", "failure", "unknown"] = "unknown"
    process: str | None = None
    command_line: str | None = None
    parent_process: str | None = None
    file_path: str | None = None
    target: str | None = None                    # group name, service name, task name, registry key…
    url: str | None = None
    domain: str | None = None
    bytes_out: int | None = None
    message: str | None = None
    raw: str | None = Field(default=None, description="original record, truncated to 4 KB")
    parser: str = ""
    parser_version: str = ""
    extra: dict[str, Any] = Field(default_factory=dict)

    def dedup_hash(self) -> str:
        """Same record ingested twice -> same hash. Uses the raw record when present, else key fields."""
        basis = self.raw if self.raw else json.dumps(
            [self.ts.isoformat(), self.host, self.user, self.src_ip, self.dst_ip, self.src_port, self.dst_port,
             self.action, self.outcome, self.process, self.command_line, self.file_path, self.url, self.target],
            default=str)
        return hashlib.sha256(f"{self.source_type}|{self.host}|{self.ts.isoformat()}|{basis}".encode("utf-8")).hexdigest()

    def finalize(self) -> "NormalizedEvent":
        if self.ts.tzinfo is None:
            self.ts = self.ts.replace(tzinfo=timezone.utc)
        self.ts = self.ts.astimezone(timezone.utc)
        if self.action not in ACTIONS:
            self.action = "other"
        if self.category == "other":
            self.category = ACTION_CATEGORY.get(self.action, "other")
        if self.raw and len(self.raw) > 4096:
            self.raw = self.raw[:4096]
        if not self.id:
            self.id = f"EVT-{self.org_id}-{self.dedup_hash()[:20]}"
        return self

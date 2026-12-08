"""Sentinel Core portal (FastAPI): SOC UI, REST API, ingestion endpoints and the shared processing pipeline."""
from __future__ import annotations

import asyncio
import csv
import hashlib
import io
import json
import logging
import os
import re
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import assistant, metrics, security, settings
from .db import get_db, iso
from .detectors import DETECTORS
from .models import INCIDENT_MODEL_VERSION, Incident, IncidentPatch, Status, TimelineEvent
from .parsers import FORMATS, parse_text, parse_wazuh_alert
from .pipeline import IngestContext, Pipeline
from .playbooks import PLAYBOOKS
from .security import User, require

logging.basicConfig(level=settings.env("LOG_LEVEL", "INFO"))
log = logging.getLogger("socshield.portal")
HERE = Path(__file__).resolve().parent.parent


def read_text_utf8(path: Path) -> str:
    """All templates/text assets are UTF-8. Never rely on the platform default (cp1252 on Windows)."""
    return path.read_text(encoding="utf-8")


def pipeline() -> Pipeline:
    return Pipeline(get_db())


async def _maintenance_loop():
    interval = settings.env_int("MAINTENANCE_INTERVAL_SECONDS", 60)
    ticks = 0
    while True:
        await asyncio.sleep(interval)
        try:
            await pipeline().playbooks.expire_due()
            ticks += 1
            if ticks % max(1, 3600 // interval) == 0:
                for org in get_db().query("SELECT id FROM orgs"):
                    pipeline().purge_old_events(org["id"])
        except Exception:
            log.exception("maintenance loop error")


@asynccontextmanager
async def lifespan(app: FastAPI):
    db = get_db()
    hint = security.ensure_admin(db)
    if hint:
        log.warning(hint)
    task = asyncio.create_task(_maintenance_loop()) if settings.env_bool("MAINTENANCE_ENABLED", True) else None
    yield
    if task:
        task.cancel()


app = FastAPI(title="Sentinel Core Portal", version=INCIDENT_MODEL_VERSION, lifespan=lifespan)
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    resp.headers.setdefault("Content-Security-Policy",
                            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'")
    return resp


# =============================================================================== public
@app.get("/", response_class=HTMLResponse)
def index():
    return read_text_utf8(HERE / "templates" / "index.html")


@app.get("/health")
def health():
    return {"status": "ok", "service": "portal", "incident_model_version": INCIDENT_MODEL_VERSION, "env": settings.env_label()}


@app.get("/health/ready")
def ready():
    try:
        v = get_db().one("SELECT MAX(version) v FROM schema_version")["v"]
        return {"status": "ready", "schema_version": v, "modes": metrics.modes()}
    except Exception as exc:
        return JSONResponse({"status": "not_ready", "error": str(exc)}, status_code=503)


# =============================================================================== auth
class LoginBody(BaseModel):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=200)


@app.post("/api/auth/login")
def auth_login(body: LoginBody, request: Request, response: Response):
    security.rate_limit(request, "login", settings.env_int("LOGIN_RATE_LIMIT_PER_MINUTE", 10), 60)
    res = security.login(get_db(), body.username, body.password, security.client_ip(request))
    if not res:
        raise HTTPException(401, "invalid username or password (or account temporarily locked)")
    token, user = res
    response.set_cookie(security.COOKIE, token, httponly=True, samesite="strict", secure=settings.cookie_secure(),
                        max_age=settings.session_hours() * 3600, path="/")
    return {"user": user.public(), "csrf_token": user.csrf}


@app.post("/api/auth/logout")
def auth_logout(request: Request, response: Response, user: User = Depends(security.current_user)):
    security.logout(get_db(), request.cookies.get(security.COOKIE, ""))
    response.delete_cookie(security.COOKIE, path="/")
    get_db().audit(user.username, "auth.logout", "user", user.username, org_id=user.org_id)
    return {"ok": True}


@app.get("/api/auth/me")
def auth_me(user: User = Depends(security.current_user)):
    return {"user": user.public(), "csrf_token": user.csrf}


# =============================================================================== dashboard
@app.get("/api/overview")
def api_overview(user: User = Depends(require("read"))):
    return metrics.overview(get_db(), user.org_id)


@app.get("/api/metrics")
def api_metrics(user: User = Depends(require("read"))):
    return metrics.soc_metrics(get_db(), user.org_id)


# =============================================================================== incidents
def _get_incident(incident_id: str, user: User) -> Incident:
    inc = pipeline().incidents.store.get(incident_id, org_id=user.org_id)
    if not inc:
        raise HTTPException(404, "incident not found")
    return inc


@app.get("/api/incidents")
def list_incidents(user: User = Depends(require("read")), limit: int = 25, offset: int = 0, severity: str | None = None,
                   status: str | None = None, category: str | None = None, q: str | None = None, host: str | None = None,
                   account: str | None = None, origin: str | None = None, since: str | None = None, until: str | None = None,
                   sort: str = "created_at", order: str = "desc", open_only: bool = False):
    items, total = pipeline().incidents.store.search(org_id=user.org_id, limit=min(limit, 200), offset=offset, severity=severity,
                                                     status=status, category=category, q=q, host=host, user=account,
                                                     origin=origin, since=since, until=until, sort=sort, order=order,
                                                     open_only=open_only)
    return {"total": total, "limit": limit, "offset": offset,
            "items": [{"id": i.id, "title": i.title, "severity": i.severity.value, "status": i.status.value,
                       "category": i.category or i.type, "attack_id": i.attack_id, "risk_score": i.risk_score,
                       "confidence": i.confidence, "confidence_label": i.confidence_label, "hosts": i.hosts,
                       "users": i.users, "origin": i.origin, "assignee": i.assignee, "event_count": i.event_count,
                       "created_at": i.created_at.isoformat(), "last_seen": i.last_seen.isoformat() if i.last_seen else None}
                      for i in items]}


def csv_safe(v: Any) -> str:
    """Neutralise spreadsheet formula injection (=, +, -, @, tab, CR)."""
    s = "" if v is None else (", ".join(map(str, v)) if isinstance(v, list) else str(v))
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


@app.get("/api/incidents/export.csv")
def export_incidents(user: User = Depends(require("read"))):
    items = pipeline().incidents.store.list(10_000, org_id=user.org_id)
    buf = io.StringIO()
    w = csv.writer(buf)
    cols = ["id", "title", "severity", "status", "category", "attack_id", "risk_score", "confidence", "hosts", "users",
            "origin", "assignee", "created_at", "closed_at", "closure_reason"]
    w.writerow(cols)
    for i in items:
        d = i.model_dump(mode="json")
        w.writerow([csv_safe(d.get(c)) for c in cols])
    get_db().audit(user.username, "incident.export", "incident", "*", {"rows": len(items)}, org_id=user.org_id)
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="socshield-incidents.csv"'})


@app.get("/api/incidents/{incident_id}")
def get_incident(incident_id: str, user: User = Depends(require("read"))):
    p = pipeline()
    inc = _get_incident(incident_id, user)
    return {"incident": inc.model_dump(mode="json"), "related": p.incidents.related(inc),
            "runs": p.playbooks.runs(user.org_id, incident_id=inc.id),
            "actions": get_db().query("SELECT * FROM response_actions WHERE incident_id=? ORDER BY created_at", (inc.id,)),
            "approvals": get_db().query("SELECT * FROM approvals WHERE incident_id=? ORDER BY requested_at", (inc.id,)),
            "assistant": assistant.explain(inc),
            "available_playbooks": [pb.id for pb in PLAYBOOKS.values() if inc.category in pb.categories]}


@app.get("/api/incidents/{incident_id}/events")
def incident_events(incident_id: str, user: User = Depends(require("read")), limit: int = 200):
    _get_incident(incident_id, user)
    rows = get_db().query("SELECT e.body FROM incident_events ie JOIN events e ON e.id=ie.event_id WHERE ie.incident_id=? "
                          "ORDER BY e.ts LIMIT ?", (incident_id, min(limit, 2000)))
    return [json.loads(r["body"]) for r in rows]


@app.patch("/api/incidents/{incident_id}")
async def patch_incident(incident_id: str, p: IncidentPatch, user: User = Depends(require("incident_write"))):
    svc = pipeline().incidents
    inc = _get_incident(incident_id, user)
    try:
        if p.assignee is not None:
            inc = svc.assign(inc, p.assignee.strip()[:100], user.username)
        if p.note:
            inc = svc.add_note(inc, p.note, user.username)
        if p.checklist_index is not None and p.checklist_done is not None:
            inc = svc.set_checklist(inc, p.checklist_index, p.checklist_done, user.username)
        if p.status:
            inc = svc.transition(inc, p.status, user.username, p.closure_reason)
            if p.status == Status.escalated:
                inc = await svc.alerting_policy(inc, reason=f"escalated by {user.username}")
    except ValueError as exc:
        raise HTTPException(409, str(exc))
    return inc.model_dump(mode="json")


@app.post("/api/incidents/{incident_id}/report")
def build_report(incident_id: str, user: User = Depends(require("incident_write"))):
    inc = pipeline().incidents.generate_report(_get_incident(incident_id, user), actor=user.username)
    return {"report_path": Path(inc.report_path).name}


@app.get("/api/incidents/{incident_id}/report")
def download_report(incident_id: str, user: User = Depends(require("read"))):
    inc = _get_incident(incident_id, user)
    if not inc.report_path or not Path(inc.report_path).exists():
        raise HTTPException(404, "report not generated yet")
    return FileResponse(inc.report_path, media_type="application/pdf", filename=f"{incident_id}.pdf")


class RunPlaybookBody(BaseModel):
    playbook_id: str
    mode: str = Field(default="dry_run", pattern="^(dry_run|active)$")


@app.post("/api/incidents/{incident_id}/playbooks/run")
async def run_playbook_manual(incident_id: str, body: RunPlaybookBody, user: User = Depends(require("playbook_run"))):
    inc = _get_incident(incident_id, user)
    if body.playbook_id not in PLAYBOOKS or inc.category not in PLAYBOOKS[body.playbook_id].categories:
        raise HTTPException(400, "playbook does not apply to this incident's category")
    if body.mode == "active" and not user.can("playbook_config"):
        raise HTTPException(403, "only admins can start active playbook runs manually")
    return await pipeline().playbooks.evaluate(inc, trigger=f"manual by {user.username}", force_mode=body.mode,
                                               force_playbook=body.playbook_id, actor=user.username)


@app.post("/api/incidents/{incident_id}/assistant/ai")
async def ai_assist(incident_id: str, user: User = Depends(require("incident_write"))):
    inc = _get_incident(incident_id, user)
    if not assistant.ai_configured():
        raise HTTPException(503, "AI assistant not configured (set LLM_API_URL and LLM_API_KEY). Rule-based guidance is shown instead.")
    try:
        text = await assistant.ai_summary(inc, incident_events(incident_id, user, 20))
    except Exception as exc:
        raise HTTPException(502, f"AI provider error: {type(exc).__name__}")
    get_db().audit(user.username, "assistant.ai", "incident", inc.id, {}, org_id=user.org_id)
    return {"label": "AI-generated — verify against the evidence", "text": text}


# legacy v1 endpoint (service token): external playbooks may still push a finished incident
@app.post("/api/incidents", status_code=201, dependencies=[Depends(security.require_service)])
def create_incident_legacy(inc: Incident):
    inc.timeline.append(TimelineEvent(step="portal", actor="system", detail=f"Incident {inc.id} created via legacy API"))
    return pipeline().incidents.store.upsert(inc).model_dump(mode="json")


# =============================================================================== uploads (Mode B)
SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


async def _read_limited(request: Request) -> bytes:
    limit = settings.max_upload_bytes()
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > limit:
        raise HTTPException(413, f"file too large: limit is {limit // (1024 * 1024)} MB")
    buf = bytearray()
    async for chunk in request.stream():
        buf.extend(chunk)
        if len(buf) > limit:
            raise HTTPException(413, f"file too large: limit is {limit // (1024 * 1024)} MB")
    return bytes(buf)


@app.post("/api/imports/preview")
async def import_preview(request: Request, filename: str, format: str = "auto", timezone_name: str | None = None,
                         user: User = Depends(require("upload"))):
    security.rate_limit(request, "upload", settings.env_int("UPLOAD_RATE_LIMIT_PER_MINUTE", 20), 60)
    clean = SAFE_NAME.sub("_", Path(filename.replace("\\", "/")).name)[:120] or "upload.log"
    if not clean.lower().endswith(settings.ALLOWED_UPLOAD_EXTENSIONS):
        raise HTTPException(415, f"unsupported file type; allowed: {', '.join(settings.ALLOWED_UPLOAD_EXTENSIONS)}")
    if format not in FORMATS:
        raise HTTPException(400, f"format must be one of {FORMATS}")
    data = await _read_limited(request)
    if not data.strip():
        raise HTTPException(400, "file is empty")
    if b"\x00" in data[:4096] and not data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        raise HTTPException(415, "file looks binary; only text log formats are accepted")
    tz = timezone_name or settings.default_timezone()
    res, det = parse_text(data, format, tz, clean, limit=200)
    sha = hashlib.sha256(data).hexdigest()
    db = get_db()
    dup = db.one("SELECT id FROM imports WHERE org_id=? AND sha256=? AND status='completed' ORDER BY created_at DESC LIMIT 1",
                 (user.org_id, sha))
    imp_id = f"IMP-{datetime.now(timezone.utc):%Y%m%d}-{secrets.token_hex(3).upper()}"
    stored = f"{imp_id}.upload"          # random server-side name: user filename never touches the filesystem
    (settings.uploads_dir() / stored).write_bytes(data)
    db.execute("INSERT INTO imports (id, org_id, filename, stored_name, sha256, size, detected_format, detection_confidence, format, "
               "timezone, status, duplicate_of, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
               (imp_id, user.org_id, clean, stored, sha, len(data), det.format, det.confidence, format, tz, "preview",
                dup["id"] if dup else None, user.username, iso()))
    db.audit(user.username, "import.preview", "import", imp_id, {"filename": clean, "size": len(data), "format": det.format},
             org_id=user.org_id)
    return {"import_id": imp_id, "filename": clean, "size": len(data), "sha256": sha,
            "detected": {"format": det.format, "confidence": det.confidence, "reason": det.reason, "uncertain": det.uncertain},
            "format_used": det.format if format == "auto" else format, "timezone": tz, "duplicate_of": dup["id"] if dup else None,
            "preview": [e.model_dump(mode="json", exclude={"raw"}) | {"raw": (e.raw or "")[:300]} for e in res.events[:25]],
            "preview_stats": {"records_sampled": res.total, "parsed": len(res.events), "failed": res.failed},
            "errors": res.errors[:20], "formats": FORMATS}


class ProcessBody(BaseModel):
    format: str = "auto"
    timezone: str | None = None
    force: bool = False


async def _process_import(imp_id: str, org_id: int, fmt: str, tz: str, actor: str) -> None:
    db = get_db()
    imp = db.one("SELECT * FROM imports WHERE id=?", (imp_id,))
    p = pipeline()
    try:
        data = (settings.uploads_dir() / imp["stored_name"]).read_bytes()
        res, det = parse_text(data, fmt, tz, imp["filename"])
        if det.format == "unknown" and fmt == "auto":
            raise ValueError(det.reason)
        db.execute("UPDATE imports SET status='processing', total_records=?, parsed=?, failed=?, format=? WHERE id=?",
                   (res.total, len(res.events), res.failed, det.format if fmt == "auto" else fmt, imp_id))
        for e in res.errors[:200]:
            p.record_error(org_id, f"record {e['record']}: {e['error']}", import_id=imp_id, sample=e.get("sample"))
        created, updated, new, dups = set(), set(), 0, 0
        chunk = settings.env_int("IMPORT_CHUNK_SIZE", 2000)
        for i in range(0, len(res.events), chunk):
            s = await p.ingest(res.events[i:i + chunk], IngestContext(org_id=org_id, origin="import", import_id=imp_id, actor=actor))
            created |= set(s.incidents_created)
            updated |= set(s.incidents_updated) - created
            new += s.stored
            dups += s.duplicates
            db.execute("UPDATE imports SET processed_records=?, new_events=?, duplicates=?, incidents_created=?, incidents_updated=? "
                       "WHERE id=?", (min(res.total, i + chunk), new, dups, len(created), len(updated), imp_id))
        db.execute("UPDATE imports SET status='completed', processed_records=total_records, completed_at=? WHERE id=?", (iso(), imp_id))
        db.audit(actor, "import.completed", "import", imp_id, {"events": new, "duplicates": dups, "incidents": sorted(created)},
                 org_id=org_id)
    except Exception as exc:
        log.exception("import failed")
        db.execute("UPDATE imports SET status='failed', error=?, completed_at=? WHERE id=?", (str(exc)[:500], iso(), imp_id))
        db.audit(actor, "import.failed", "import", imp_id, {"error": str(exc)[:200]}, org_id=org_id)


@app.post("/api/imports/{imp_id}/process")
async def import_process(imp_id: str, body: ProcessBody, background: BackgroundTasks, user: User = Depends(require("upload"))):
    db = get_db()
    imp = db.one("SELECT * FROM imports WHERE id=? AND org_id=?", (imp_id, user.org_id))
    if not imp:
        raise HTTPException(404, "import not found")
    if imp["status"] not in ("preview", "failed"):
        raise HTTPException(409, f"import is already {imp['status']}")
    if imp["duplicate_of"] and not body.force:
        raise HTTPException(409, f"identical file already imported as {imp['duplicate_of']}; resend with force=true to re-run "
                                 f"(events are de-duplicated either way)")
    if body.format not in FORMATS:
        raise HTTPException(400, "unknown format")
    tz = body.timezone or imp["timezone"]
    db.execute("UPDATE imports SET status='queued', timezone=? WHERE id=?", (tz, imp_id))
    background.add_task(_process_import, imp_id, user.org_id, body.format, tz, user.username)
    return {"import_id": imp_id, "status": "queued"}


@app.get("/api/imports")
def list_imports(user: User = Depends(require("read")), limit: int = 50):
    return get_db().query("SELECT id, filename, size, detected_format, format, timezone, status, total_records, processed_records, "
                          "parsed, failed, duplicates, new_events, incidents_created, incidents_updated, error, duplicate_of, "
                          "created_by, created_at, completed_at FROM imports WHERE org_id=? ORDER BY created_at DESC LIMIT ?",
                          (user.org_id, min(limit, 500)))


@app.get("/api/imports/{imp_id}")
def get_import(imp_id: str, user: User = Depends(require("read"))):
    db = get_db()
    imp = db.one("SELECT * FROM imports WHERE id=? AND org_id=?", (imp_id, user.org_id))
    if not imp:
        raise HTTPException(404, "import not found")
    imp.pop("stored_name", None)
    imp["errors"] = db.query("SELECT ts, error, sample FROM ingest_errors WHERE import_id=? ORDER BY id LIMIT 50", (imp_id,))
    imp["incidents"] = [r["id"] for r in db.query("SELECT id FROM incidents WHERE org_id=? AND body LIKE ?",
                                                  (user.org_id, f'%"{imp_id}"%'))]
    return imp


# =============================================================================== live ingestion (Mode A)
class EventsBody(BaseModel):
    format: str = "auto"
    timezone: str | None = None
    lines: list[str] = Field(default_factory=list, max_length=5000)
    records: list[dict] = Field(default_factory=list, max_length=5000)


@app.post("/api/ingest/events")
async def ingest_events(body: EventsBody, request: Request):
    src = security.source_from_request(request)
    security.rate_limit(request, f"ingest:{src['id']}", settings.env_int("INGEST_RATE_LIMIT_PER_MINUTE", 600), 60)
    p = pipeline()
    events, errors = [], []
    tz = body.timezone or settings.default_timezone()
    if body.lines:
        res, _ = parse_text("\n".join(body.lines), body.format if body.format != "auto" else "auto", tz)
        events += res.events
        errors += res.errors
    if body.records:
        res, _ = parse_text("\n".join(json.dumps(r) for r in body.records),
                            body.format if body.format in ("windows_json", "wazuh_json") else "jsonl", tz)
        events += res.events
        errors += res.errors
    for e in events:
        e.host = e.host or src["name"]
        e.host_id = src["id"]
    for err in errors[:20]:
        p.record_error(src["org_id"], f"{err['error']}", source_id=src["id"], sample=err.get("sample"))
    s = await p.ingest(events, IngestContext(org_id=src["org_id"], origin="live", source_id=src["id"], actor=f"source:{src['name']}"))
    if errors:
        get_db().execute("UPDATE sources SET errors=errors+? WHERE id=?", (len(errors), src["id"]))
    return {"accepted": s.received, "stored": s.stored, "duplicates": s.duplicates, "parse_errors": len(errors),
            "incidents_created": s.incidents_created, "incidents_updated": s.incidents_updated}


class HeartbeatBody(BaseModel):
    hostname: str | None = Field(default=None, max_length=200)
    os: str | None = Field(default=None, max_length=100)
    agent_version: str | None = Field(default=None, max_length=50)
    log_sources: list[dict] = Field(default_factory=list, max_length=50)
    error: str | None = Field(default=None, max_length=500)


@app.post("/api/ingest/heartbeat")
def heartbeat(body: HeartbeatBody, request: Request):
    src = security.source_from_request(request)
    get_db().execute("UPDATE sources SET last_heartbeat=?, os=COALESCE(?, os), agent_version=?, log_sources=?, "
                     "last_error=COALESCE(?, last_error) WHERE id=?",
                     (iso(), body.os, body.agent_version, json.dumps(body.log_sources), body.error, src["id"]))
    if body.error:
        pipeline().record_error(src["org_id"], f"collector: {body.error}", source_id=src["id"])
    return {"ok": True, "server_time": iso()}


@app.post("/api/ingest/wazuh")
async def ingest_wazuh(payload: dict, request: Request):
    """Wazuh integration (custom integration or the `shuffle` integration pointed here). Token in header or ?token=."""
    src = security.source_from_request(request)
    events = parse_wazuh_alert(payload)
    get_db().execute("UPDATE sources SET last_heartbeat=? WHERE id=?", (iso(), src["id"]))
    s = await pipeline().ingest(events, IngestContext(org_id=src["org_id"], origin="live", source_id=src["id"], actor="wazuh"))
    return s.dict()


@app.post("/api/internal/ingest/wazuh", dependencies=[Depends(security.require_service)])
async def internal_wazuh(payload: dict, origin: str = "live", org_id: int = 1):
    if origin not in ("live", "simulation"):
        raise HTTPException(400, "origin must be live or simulation")
    s = await pipeline().ingest(parse_wazuh_alert(payload), IngestContext(org_id=org_id, origin=origin, actor="playbook-runner"))
    return s.dict()


@app.post("/api/internal/ingest/events", dependencies=[Depends(security.require_service)])
async def internal_events(body: EventsBody, origin: str = "simulation", org_id: int = 1):
    if origin not in ("live", "simulation"):
        raise HTTPException(400, "origin must be live or simulation")
    text = "\n".join(body.lines) if body.lines else "\n".join(json.dumps(r) for r in body.records)
    fmt = body.format if body.format != "auto" else ("linux_syslog" if body.lines else "jsonl")
    res, _ = parse_text(text, fmt, body.timezone or "UTC")
    s = await pipeline().ingest(res.events, IngestContext(org_id=org_id, origin=origin, actor="playbook-runner"))
    return {**s.dict(), "parse_errors": res.errors[:10]}


# =============================================================================== sources / hosts
class SourceBody(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    os: str | None = Field(default=None, max_length=50)
    kind: str = Field(default="agent", pattern="^(agent|wazuh|syslog|api)$")
    criticality: str | None = Field(default=None, pattern="^(low|medium|high|critical)$")


@app.get("/api/sources")
def list_sources(user: User = Depends(require("read"))):
    stale = settings.heartbeat_stale_seconds()
    rows = get_db().query("SELECT id, name, os, kind, created_at, created_by, last_seen, last_heartbeat, agent_version, log_sources, "
                          "events_received, events_processed, errors, last_error, enabled, criticality FROM sources WHERE org_id=? "
                          "ORDER BY name", (user.org_id,))
    for r in rows:
        r["status"] = metrics.source_status(r, stale)
        r["log_sources"] = json.loads(r["log_sources"]) if r["log_sources"] else []
    return rows


@app.post("/api/sources", status_code=201)
def create_source(body: SourceBody, user: User = Depends(require("sources_write"))):
    token = security.new_source_token()
    sid = f"SRC-{secrets.token_hex(4).upper()}"
    get_db().execute("INSERT INTO sources (id, org_id, name, os, kind, token_hash, created_at, created_by, criticality) "
                     "VALUES (?,?,?,?,?,?,?,?,?)", (sid, user.org_id, body.name.strip(), body.os, body.kind, security.sha(token),
                                                    iso(), user.username, body.criticality))
    get_db().audit(user.username, "source.created", "source", sid, {"name": body.name, "kind": body.kind}, org_id=user.org_id)
    return {"id": sid, "token": token, "note": "Copy this token now; it is stored hashed and cannot be shown again."}


class SourcePatch(BaseModel):
    enabled: bool | None = None
    criticality: str | None = Field(default=None, pattern="^(low|medium|high|critical)$")


@app.patch("/api/sources/{sid}")
def patch_source(sid: str, body: SourcePatch, user: User = Depends(require("sources_write"))):
    db = get_db()
    if not db.one("SELECT id FROM sources WHERE id=? AND org_id=?", (sid, user.org_id)):
        raise HTTPException(404, "source not found")
    if body.enabled is not None:
        db.execute("UPDATE sources SET enabled=? WHERE id=?", (int(body.enabled), sid))
    if body.criticality:
        db.execute("UPDATE sources SET criticality=? WHERE id=?", (body.criticality, sid))
    db.audit(user.username, "source.updated", "source", sid, body.model_dump(exclude_none=True), org_id=user.org_id)
    return {"ok": True}


@app.post("/api/sources/{sid}/rotate")
def rotate_source(sid: str, user: User = Depends(require("sources_write"))):
    db = get_db()
    if not db.one("SELECT id FROM sources WHERE id=? AND org_id=?", (sid, user.org_id)):
        raise HTTPException(404, "source not found")
    token = security.new_source_token()
    db.execute("UPDATE sources SET token_hash=? WHERE id=?", (security.sha(token), sid))
    db.audit(user.username, "source.token_rotated", "source", sid, {}, org_id=user.org_id)
    return {"id": sid, "token": token}


@app.delete("/api/sources/{sid}")
def delete_source(sid: str, user: User = Depends(require("sources_write"))):
    n = get_db().execute("DELETE FROM sources WHERE id=? AND org_id=?", (sid, user.org_id))
    if not n:
        raise HTTPException(404, "source not found")
    get_db().audit(user.username, "source.deleted", "source", sid, {}, org_id=user.org_id)
    return {"ok": True}


@app.get("/api/ingest-errors")
def ingest_errors(user: User = Depends(require("read")), limit: int = 100):
    return get_db().query("SELECT * FROM ingest_errors WHERE org_id=? ORDER BY id DESC LIMIT ?", (user.org_id, min(limit, 1000)))


# =============================================================================== rules
@app.get("/api/rules")
def list_rules(user: User = Depends(require("read"))):
    cfg = pipeline().rule_config(user.org_id)
    counts = {r["rule_id"]: r["n"] for r in get_db().query(
        "SELECT json_extract(body,'$.rule_id') rule_id, COUNT(*) n FROM incidents WHERE org_id=? GROUP BY rule_id", (user.org_id,))}
    out = []
    for rid, d in DETECTORS.items():
        out.append({**d.describe(), **cfg[rid], "incidents": counts.get(rid, 0)})
    return out


class RulePatch(BaseModel):
    enabled: bool | None = None
    thresholds: dict[str, float | int] | None = None


@app.patch("/api/rules/{rule_id}")
def patch_rule(rule_id: str, body: RulePatch, user: User = Depends(require("rules_write"))):
    if rule_id not in DETECTORS:
        raise HTTPException(404, "unknown rule")
    d = DETECTORS[rule_id]
    cur = pipeline().rule_config(user.org_id)[rule_id]
    th = dict(cur["thresholds"])
    for k, v in (body.thresholds or {}).items():
        if k not in d.defaults:
            raise HTTPException(400, f"unknown threshold '{k}' for {rule_id}; valid: {sorted(d.defaults)}")
        if v < 0:
            raise HTTPException(400, f"threshold '{k}' must be >= 0")
        th[k] = type(d.defaults[k])(v)
    enabled = cur["enabled"] if body.enabled is None else body.enabled
    db = get_db()
    db.execute("INSERT OR REPLACE INTO rule_config (org_id, rule_id, enabled, thresholds, updated_by, updated_at) VALUES (?,?,?,?,?,?)",
               (user.org_id, rule_id, int(enabled), json.dumps({k: v for k, v in th.items()}), user.username, iso()))
    db.audit(user.username, "rule.updated", "rule", rule_id,
             {"before": {"enabled": cur["enabled"], "thresholds": cur["thresholds"]}, "after": {"enabled": enabled, "thresholds": th}},
             org_id=user.org_id)
    return pipeline().rule_config(user.org_id)[rule_id]


class RuleTestBody(BaseModel):
    text: str = Field(max_length=2_000_000)
    format: str = "auto"
    timezone: str | None = None
    thresholds: dict[str, float | int] | None = None


@app.post("/api/rules/{rule_id}/test")
def test_rule(rule_id: str, body: RuleTestBody, user: User = Depends(require("read"))):
    """Safe dry run: parses the sample, runs one detector in memory. Nothing is stored, nothing is triggered."""
    if rule_id not in DETECTORS:
        raise HTTPException(404, "unknown rule")
    res, det = parse_text(body.text, body.format, body.timezone or "UTC")
    for e in res.events:
        e.finalize()
    cfg = pipeline().rule_config(user.org_id)[rule_id]["thresholds"]
    findings = DETECTORS[rule_id].run(res.events, {**cfg, **(body.thresholds or {})}, pipeline().org_context(user.org_id))
    return {"format": det.format, "parsed": len(res.events), "errors": res.errors[:10],
            "findings": [{"title": f.title, "severity": f.severity, "confidence": f.confidence, "attack_id": f.attack_id,
                          "rationale": f.rationale, "events": len(f.events), "evidence": f.evidence} for f in findings]}


@app.get("/api/coverage")
def coverage(user: User = Depends(require("read"))):
    observed = {r["attack_id"] for r in get_db().query("SELECT DISTINCT attack_id FROM incidents WHERE org_id=? AND attack_id<>''",
                                                       (user.org_id,))}
    return {"observed": sorted(observed),
            "rule_coverage": sorted({t for d in DETECTORS.values() for t in d.attack}),
            "note": "observed = techniques in stored incidents; rule_coverage = techniques a rule can emit (tested with synthetic data only)"}


@app.get("/api/navigator/layer")
def get_layer(user: User = Depends(require("read"))):
    info = pipeline().incidents.refresh_navigator(user.org_id)
    return FileResponse(info["path"], media_type="application/json", filename="socshield-layer.json")


# =============================================================================== playbooks, approvals, actions
@app.get("/api/playbooks")
def list_playbooks(user: User = Depends(require("read"))):
    eng = pipeline().playbooks
    stats = {}
    for r in get_db().query("SELECT playbook_id, state, COUNT(*) n FROM playbook_runs WHERE org_id=? GROUP BY playbook_id, state",
                            (user.org_id,)):
        stats.setdefault(r["playbook_id"], {})[r["state"]] = r["n"]
    return [{**pb.describe(eng.config(pb.id, user.org_id)), "runs": stats.get(pb.id, {}),
             "adapter": settings.response_adapter()} for pb in PLAYBOOKS.values()]


class PlaybookPatch(BaseModel):
    enabled: bool | None = None
    mode: str | None = Field(default=None, pattern="^(dry_run|active)$")
    policy: dict[str, Any] | None = None


@app.patch("/api/playbooks/{pb_id}")
def patch_playbook(pb_id: str, body: PlaybookPatch, user: User = Depends(require("playbook_config"))):
    try:
        return pipeline().playbooks.set_config(pb_id, user.username, user.org_id, body.enabled, body.mode, body.policy)
    except KeyError:
        raise HTTPException(404, "unknown playbook")
    except (ValueError, TypeError) as exc:
        raise HTTPException(400, str(exc))


@app.get("/api/playbook-runs")
def list_runs(user: User = Depends(require("read")), limit: int = 100):
    return pipeline().playbooks.runs(user.org_id, limit=min(limit, 500))


@app.post("/api/playbook-runs/{run_id}/retry")
async def retry_run(run_id: str, user: User = Depends(require("playbook_run"))):
    eng = pipeline().playbooks
    run = eng.get_run(run_id)
    if not run or run["org_id"] != user.org_id:
        raise HTTPException(404, "run not found")
    try:
        return await eng.retry_run(run_id, user.username)
    except ValueError as exc:
        raise HTTPException(409, str(exc))


@app.get("/api/approvals")
def list_approvals(user: User = Depends(require("read")), status: str = "pending"):
    return get_db().query("SELECT * FROM approvals WHERE org_id=? AND (?='all' OR status=?) ORDER BY requested_at DESC LIMIT 200",
                          (user.org_id, status, status))


class DecisionBody(BaseModel):
    approve: bool
    reason: str | None = Field(default=None, max_length=1000)


@app.post("/api/approvals/{approval_id}")
async def decide(approval_id: str, body: DecisionBody, user: User = Depends(require("read"))):
    if not user.can("approve"):
        raise HTTPException(403, f"approving response actions requires role in {settings.approver_roles()}")
    try:
        return await pipeline().playbooks.decide(approval_id, body.approve, user.username, body.reason, user.org_id)
    except KeyError:
        raise HTTPException(404, "approval not found")
    except ValueError as exc:
        raise HTTPException(409, str(exc))


@app.get("/api/actions")
def list_actions(user: User = Depends(require("read")), limit: int = 200):
    return get_db().query("SELECT * FROM response_actions WHERE org_id=? ORDER BY created_at DESC LIMIT ?", (user.org_id, min(limit, 1000)))


def _own_action(aid: str, user: User) -> None:
    if not get_db().one("SELECT id FROM response_actions WHERE id=? AND org_id=?", (aid, user.org_id)):
        raise HTTPException(404, "action not found")


@app.post("/api/actions/{aid}/rollback")
async def rollback_action(aid: str, user: User = Depends(require("read"))):
    if not user.can("approve"):
        raise HTTPException(403, "rollback requires an approver role")
    _own_action(aid, user)
    try:
        return await pipeline().playbooks.rollback(aid, user.username)
    except ValueError as exc:
        raise HTTPException(409, str(exc))


@app.post("/api/actions/{aid}/verify")
async def verify_action(aid: str, user: User = Depends(require("incident_write"))):
    _own_action(aid, user)
    r = await pipeline().playbooks.verify(aid)
    get_db().audit(user.username, "response.verify", "response_action", aid, r, org_id=user.org_id)
    return r


@app.post("/api/actions/expire-now")
async def expire_now(user: User = Depends(require("playbook_config"))):
    return await pipeline().playbooks.expire_due()


# =============================================================================== settings, users, audit
SETTING_KEYS = {"org_name": str, "asset_criticality": dict, "ioc_blocklist": list, "privileged_users": list,
                "scanner_allowlist": list, "retention_days": int, "alerting": dict}


@app.get("/api/settings")
def get_settings(user: User = Depends(require("read"))):
    db = get_db()
    org = db.one("SELECT name FROM orgs WHERE id=?", (user.org_id,))
    vals = {k: db.get_setting(k, None, user.org_id) for k in SETTING_KEYS}
    vals["org_name"] = vals["org_name"] or (org["name"] if org else "")
    vals["retention_days"] = vals["retention_days"] or settings.retention_days()
    vals["alerting"] = vals["alerting"] or {"min_severity": settings.env("ALERT_MIN_SEVERITY", "high")}
    for k in ("asset_criticality",):
        vals[k] = vals[k] or {}
    for k in ("ioc_blocklist", "privileged_users", "scanner_allowlist"):
        vals[k] = vals[k] or []
    return {"values": vals, "integrations": metrics.modes(),
            "secrets_note": "API keys and webhooks are read from environment variables (.env) and are never returned by the API.",
            "auth": {"session_hours": settings.session_hours(), "approver_roles": settings.approver_roles(),
                     "cookie_secure": settings.cookie_secure()},
            "response_policy": {"adapter": settings.response_adapter(), "allowlist": settings.block_allowlist(),
                                "default_playbook_mode": settings.playbook_default_mode()}}


@app.put("/api/settings")
def put_settings(body: dict, user: User = Depends(require("settings_write"))):
    db = get_db()
    changed = {}
    for k, v in body.items():
        if k not in SETTING_KEYS:
            raise HTTPException(400, f"unknown setting '{k}'")
        if not isinstance(v, SETTING_KEYS[k]):
            raise HTTPException(400, f"setting '{k}' must be a {SETTING_KEYS[k].__name__}")
        if k == "asset_criticality" and any(x not in ("low", "medium", "high", "critical") for x in v.values()):
            raise HTTPException(400, "asset criticality values must be low|medium|high|critical")
        if k == "alerting" and v.get("min_severity") not in ("low", "medium", "high", "critical"):
            raise HTTPException(400, "alerting.min_severity must be low|medium|high|critical")
        if k == "retention_days" and not 1 <= v <= 3650:
            raise HTTPException(400, "retention_days must be 1..3650")
        if isinstance(v, list):
            v = [str(x).strip()[:300] for x in v if str(x).strip()][:5000]
        if k == "org_name":
            db.execute("UPDATE orgs SET name=? WHERE id=?", (v.strip()[:100], user.org_id))
        db.set_setting(k, v, user.username, user.org_id)
        changed[k] = v if not isinstance(v, list) else f"{len(v)} entries"
    db.audit(user.username, "settings.updated", "settings", ",".join(changed), changed, org_id=user.org_id)
    return get_settings(user)


class UserBody(BaseModel):
    username: str = Field(min_length=3, max_length=50, pattern=r"^[A-Za-z0-9._@-]+$")
    password: str = Field(min_length=12, max_length=200)
    role: str = Field(pattern="^(viewer|analyst|admin)$")
    display_name: str | None = Field(default=None, max_length=100)


@app.get("/api/users")
def list_users(user: User = Depends(require("users_write"))):
    return get_db().query("SELECT id, username, role, display_name, active, created_at, last_login FROM users WHERE org_id=?",
                          (user.org_id,))


@app.get("/api/assignees")
def assignees(user: User = Depends(require("read"))):
    return [r["username"] for r in get_db().query("SELECT username FROM users WHERE org_id=? AND active=1 AND role<>'viewer'",
                                                  (user.org_id,))]


@app.post("/api/users", status_code=201)
def create_user(body: UserBody, user: User = Depends(require("users_write"))):
    if (why := security.password_problems(body.password)):
        raise HTTPException(400, why)
    db = get_db()
    if db.one("SELECT id FROM users WHERE username=?", (body.username,)):
        raise HTTPException(409, "username already exists")
    db.execute("INSERT INTO users (org_id, username, password_hash, role, display_name, created_at) VALUES (?,?,?,?,?,?)",
               (user.org_id, body.username, security.hash_password(body.password), body.role, body.display_name, iso()))
    db.audit(user.username, "user.created", "user", body.username, {"role": body.role}, org_id=user.org_id)
    return {"ok": True}


class UserPatch(BaseModel):
    role: str | None = Field(default=None, pattern="^(viewer|analyst|admin)$")
    active: bool | None = None
    password: str | None = Field(default=None, max_length=200)


@app.patch("/api/users/{uid}")
def patch_user(uid: int, body: UserPatch, user: User = Depends(require("users_write"))):
    db = get_db()
    target = db.one("SELECT * FROM users WHERE id=? AND org_id=?", (uid, user.org_id))
    if not target:
        raise HTTPException(404, "user not found")
    if uid == user.id and (body.role not in (None, "admin") or body.active is False):
        raise HTTPException(400, "you cannot demote or deactivate yourself")
    if body.role:
        db.execute("UPDATE users SET role=? WHERE id=?", (body.role, uid))
    if body.active is not None:
        db.execute("UPDATE users SET active=? WHERE id=?", (int(body.active), uid))
        if not body.active:
            db.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
    if body.password:
        if (why := security.password_problems(body.password)):
            raise HTTPException(400, why)
        db.execute("UPDATE users SET password_hash=? WHERE id=?", (security.hash_password(body.password), uid))
        db.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
    db.audit(user.username, "user.updated", "user", target["username"],
             {"role": body.role, "active": body.active, "password_reset": bool(body.password)}, org_id=user.org_id)
    return {"ok": True}


@app.get("/api/audit")
def audit(user: User = Depends(require("read")), limit: int = 200, action: str | None = None):
    sql, p = "SELECT * FROM audit_log WHERE org_id=?", [user.org_id]
    if action:
        sql += " AND action LIKE ?"; p.append(f"{action}%")
    rows = get_db().query(sql + " ORDER BY id DESC LIMIT ?", p + [min(limit, 2000)])
    for r in rows:
        r["details"] = json.loads(r["details"] or "{}")
    return rows


@app.get("/api/slack/outbox")
def slack_outbox(user: User = Depends(require("read")), limit: int = 30):
    p = settings.slack_outbox_path()
    if not p.exists():
        return []
    lines = read_text_utf8(p).strip().splitlines()[-limit:]
    return [json.loads(x) for x in reversed(lines) if x.strip()]


class ResetBody(BaseModel):
    confirm: str


@app.post("/api/admin/reset-demo")
def reset_demo(body: ResetBody, user: User = Depends(require("data_reset"))):
    """Deletes operational data (events, incidents, imports, runs, actions, approvals, outbox). Keeps users,
    settings, rules, sources and the audit log (the reset itself is audited)."""
    if body.confirm != "RESET":
        raise HTTPException(400, "send {\"confirm\": \"RESET\"} to confirm")
    db = get_db()
    with db.tx() as c:
        for t in ("incident_events", "events", "incidents", "imports", "playbook_runs", "response_actions", "approvals", "ingest_errors"):
            c.execute(f"DELETE FROM {t} WHERE {'1=1' if t == 'incident_events' else 'org_id=?'}", () if t == "incident_events" else (user.org_id,))
    for p in (settings.slack_outbox_path(), settings.data_dir() / "mock_response_actions.jsonl"):
        if p.exists():
            p.unlink()
    for f in settings.uploads_dir().glob("*.upload"):
        f.unlink()
    db.audit(user.username, "admin.reset_demo", "org", str(user.org_id), {}, org_id=user.org_id)
    return {"ok": True}


# =============================================================================== simulation (demo)
SCENARIOS = ("ssh-bruteforce", "password-spray", "port-scan", "phishing", "ransomware", "c2-beacon", "privesc", "persistence",
             "low-risk", "repeat-attack")


@app.get("/api/simulate")
def list_scenarios(user: User = Depends(require("read"))):
    return {"scenarios": SCENARIOS, "runner": settings.runner_url() or None}


@app.post("/api/simulate/{scenario}")
async def simulate(scenario: str, user: User = Depends(require("simulate"))):
    """Asks the playbook runner to generate benign synthetic events, which come back through the real ingestion
    pipeline (Wazuh-format for SSH). Errors are reported, never masked."""
    if scenario not in SCENARIOS:
        raise HTTPException(404, f"unknown scenario; choose one of {SCENARIOS}")
    runner = settings.runner_url()
    if not runner:
        raise HTTPException(503, "PLAYBOOK_RUNNER_URL is not set, so the simulator cannot be reached. "
                                 "Start all services with `python scripts/socshield.py run`.")
    try:
        async with httpx.AsyncClient(timeout=120, trust_env=False) as c:   # never route localhost via a system proxy
            r = await c.post(f"{runner}/simulate/{scenario}", headers={"X-SOCShield-Token": settings.service_token()})
    except httpx.HTTPError as exc:
        raise HTTPException(502, f"playbook runner unreachable at {runner}: {type(exc).__name__}")
    if r.status_code >= 400:
        raise HTTPException(502, f"playbook runner returned HTTP {r.status_code}: {r.text[:300]}")
    get_db().audit(user.username, "simulate", "scenario", scenario, {}, org_id=user.org_id)
    return r.json()


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=settings.env("PORTAL_HOST", "127.0.0.1"), port=settings.env_int("PORTAL_PORT", 8080))

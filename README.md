# Sentinel Core — Automated Threat Detection and Response

Sentinel Core (formerly SOCShield) is a self-hosted SOC L1 platform for startups. It ingests security logs (live collectors, Wazuh, or uploaded files), normalizes them, runs seven
detection categories, correlates findings into tickets, scores **severity / confidence / risk** separately,
guides L1 investigation, and runs **approval-gated SOAR playbooks**. It runs on Windows, macOS and Linux
(Python 3.11+) or in Docker, and the default demo needs no API keys.

> **Honesty defaults.** Out of the box, threat intel is **Mock** (labelled everywhere), the response adapter is
> **mock** (it records what it *would* do and never changes a firewall), disruptive actions **require approval**,
> and a block is shown as "enforced" only when a real adapter confirms it. A risk score is a prioritisation aid,
> not proof of an attacker.

---

## Quick start — Windows PowerShell (no Bash, no Docker)

```powershell
# 1. one-time: get the code and create a virtual environment (Python 3.11+ from python.org, "Add to PATH" ticked)
cd C:\path\to\socshield
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt

# 2. start everything (creates .env from .env.example on first run)
.\.venv\Scripts\python.exe scripts\socshield.py run
#    or simply:  .\scripts\run_local.ps1          (creates .venv automatically)
#    If scripts are blocked:  Set-ExecutionPolicy -Scope Process Bypass

# 3. sign in at http://localhost:8080  as  admin
Get-Content .\data\initial_admin_password.txt      # random first-run password (unless ADMIN_PASSWORD is set in .env)
#    For a fixed local demo password, see "Fixed demo password" below.
```

| Service | URL | Purpose |
|---|---|---|
| Portal (UI + API) | http://localhost:8080 | dashboard, ingestion, incidents, playbooks, `/health`, `/health/ready` |
| Risk engine | http://localhost:8081 | threat-intel enrichment (VirusTotal / AbuseIPDB / URLhaus adapters), `/health` |
| Playbook runner | http://localhost:8082 | Wazuh/Shuffle webhook, simulator, iptables backend, `/health` |

All three bind to **127.0.0.1** by default (`BIND_HOST` in `.env`).

Other launcher commands (same on every OS):

```powershell
.\.venv\Scripts\python.exe scripts\socshield.py demo                 # run + fire one SSH brute-force simulation
.\.venv\Scripts\python.exe scripts\socshield.py status               # health of the three services
.\.venv\Scripts\python.exe scripts\socshield.py simulate port-scan   # send one synthetic scenario to a running stack
.\.venv\Scripts\python.exe scripts\socshield.py test                 # full test suite
.\.venv\Scripts\python.exe scripts\socshield.py reset --yes          # SAFE DEMO RESET: deletes data\, generated PDFs, layer
```
**Shutdown:** press `Ctrl+C` in the launcher window (all three services stop). Data persists in `data\incidents.db`.

## Quick start — Docker (Linux/macOS/Windows Docker Desktop)

```bash
cp .env.example .env            # PowerShell: Copy-Item .env.example .env   — then CHANGE WEBHOOK_SHARED_SECRET
docker compose up -d --build    # add --profile demo to fire one synthetic brute force
docker compose exec portal cat /data/initial_admin_password.txt
docker compose ps               # health status;  docker compose logs -f portal
docker compose down             # stop (data stays in named volumes);  docker compose down -v  = wipe data
```
Containers run as a non-root user with a read-only root filesystem and no capabilities. See
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for TLS, PostgreSQL path, real containment and Wazuh.

---

## The two workflows (one shared pipeline)

```
 live agent ─┐                                                    ┌─ Workflow 1: ticket, notify (High/Critical),
 Wazuh ──────┼─> validate -> parse -> normalize -> dedup -> store │   PDF report, optional Jira/webhook ticket,
 upload ─────┤      -> detect (7 rules) -> correlate -> score ────┤   analyst lifecycle, notes, checklist
 simulator ──┘                                                    └─ Workflow 2: playbook selection by category,
                                                                      severity, confidence & policy -> enrich ->
                                                                      notify -> approve/auto -> adapter -> verify,
                                                                      expiry/rollback, recurrence tracking
```
Everything (events, imports, incidents, playbook runs, actions, approvals, audit) is stored in SQLite with
numbered migrations; v1.0 databases upgrade in place. Live, imported and simulated events are tagged
(`origin`) and every incident links back to its events and import IDs.

## Feature status (verified by the test suite unless stated)

| Area | Status | Notes |
|---|---|---|
| UTF-8 crash on Windows (`'charmap' codec … 0x9d`) | **Fixed** | regression test + static check for any unencoded text I/O |
| "Simulate" button → real pipeline → persistent incident | **Done** | 10 benign scenarios; errors are surfaced, never masked |
| Upload & analyze (.log .txt .json .jsonl .csv) | **Done** | preview, auto-detect + manual format, timezone, progress, history, duplicate-file handling |
| Live monitoring (agent, heartbeats, health, errors) | **Done** | stdlib agent: Linux file tail; Windows via `wevtutil` (Windows path unit-tested, not run on a real Windows host here) |
| Wazuh intake | **Done** | `shuffle` integration → runner `/hooks/shuffle`, or `/api/ingest/wazuh` with a source token. Not tested against a live Wazuh manager |
| 7 detectors (positive/negative/boundary tests) | **Done** | brute force & spraying, port scan, phishing/malicious URL, ransomware-like + recovery tampering, C2/beaconing, privilege escalation, persistence — see [docs/DETECTION.md](docs/DETECTION.md) |
| Severity / confidence / risk, explained | **Done** | configurable weights, per-factor breakdown in UI and PDF |
| Correlation & duplicate suppression | **Done** | dedup by record hash; findings within `CORRELATION_WINDOW_SECONDS` update one incident |
| Incident lifecycle, assignment, notes, checklist | **Done** | closure requires a reason; reopen supported; MTTD/MTTA/MTTR from stored timestamps |
| Investigation assistant | **Done** (rule-based) | facts / inferences / recommendations separated. Optional LLM summary (OpenAI-compatible) is implemented but **not tested against a real provider** |
| Playbook engine (state machine, dry run, approvals, retries, timeouts, idempotency, audit) | **Done** | 7 playbooks; PB-BF-001 active with mock adapter + approval; others dry-run by default |
| Response adapters | mock **Done**; runner/iptables **Done** (live mode tested with a fake `iptables` binary); Wazuh AR **implemented, untested** | `isolate_host`, `disable_account`, `block_domain` have **no real adapter** — recorded for manual action |
| Prevention & recurrence | **Done** | block TTL + automatic rollback, verify, recurrence alerts, attacker-IP-change linking |
| Threat intel (VT, AbuseIPDB, URLhaus) | mock **Done**; live adapters with timeout/429/401 handling + cache **unit-tested with mocked HTTP**, not against real APIs | private/documentation IPs are never sent to providers |
| Auth, roles, CSRF, rate limits, audit | **Done** | scrypt, HttpOnly SameSite=Strict cookies, lockout, per-source collector tokens |
| Organisation isolation | **Partial** | data model and API queries are org-scoped and an isolation test passes; there is no org-management UI and no claim of production-grade multi-tenancy |
| PDF reports, ATT&CK Navigator layer | **Done** | built only from stored data / techniques that fired |
| Slack | mock outbox **Done**; live webhook implemented, not tested against Slack | |
| External ticketing (webhook / Jira) | webhook tested with mocked HTTP; Jira **untested** | built-in queue works without either |
| Planned | — | PostgreSQL driver, SSO/OIDC, org admin UI, more parsers (cloud audit logs), EDR adapters — [docs/ROADMAP.md](docs/ROADMAP.md) |

## Using it

**Upload logs (Mode B):** Ingestion Center → drop a file → check the detected format/preview (change the format or
timezone if needed) → *Process*. Sample files: `tests/fixtures/` (`auth.log`, `windows_security.json`,
`events.jsonl`, `firewall.csv`, `wazuh_alerts.json`, `notes.txt`).

**Live monitoring (Mode A):** Hosts & Sources → *Create & get token* → run the agent on the host:
```powershell
# Windows (elevated PowerShell, reads Security/System/Sysmon)
python scripts\collector\socshield_agent.py --server http://SOC-HOST:8080 --token sss_... `
  --windows-channel Security --windows-channel System --windows-channel "Microsoft-Windows-Sysmon/Operational"
```
```bash
# Linux
sudo python3 scripts/collector/socshield_agent.py --server http://SOC-HOST:8080 --token sss_... --file /var/log/auth.log --file /var/log/kern.log
```
Sources show **Not connected** until the first heartbeat, **Connected** while heartbeats arrive, **Stale** after
`COLLECTOR_STALE_SECONDS`.

**Playbooks:** a High brute-force incident triggers PB-BF-001 → Playbooks page → *Approve* → the mock adapter records
the block and the UI says **"MOCK — recorded, NOT enforced"**. Real enforcement requires
`RESPONSE_ADAPTER=runner` + `IPTABLES_MODE=live` on a Linux host (see DEPLOYMENT). Auto-containment is off unless an
admin enables it per playbook with risk and confidence thresholds.

## Manual verification checklist (benign synthetic data)

1. `python scripts\socshield.py run`, open http://localhost:8080, sign in → Overview shows **0** everywhere and sources **Not connected**.
2. Overview → scenario `ssh-bruteforce` → **Simulate** → you land on a new incident: severity High, ATT&CK T1110.001, 37 events, risk breakdown, threat intel marked **Mock**.
3. Incident → *Timeline* shows detect → enrich → score → notify [mock] → ticket (not configured) → report → playbook awaiting approval. *Download PDF* contains the incident ID, IP 203.0.113.42, T1110.001.
4. Click **Simulate** again → toast says *37 duplicates, 0 incidents* (no duplicate ticket).
5. Playbooks → **Approve** → toast/Response tab: `executed; enforced=False; MOCK …`. Incident status is *not* "contained" and no IOC shows "blocked".
6. Incident → *Acknowledge* → *Investigate* → add a note → *Resolve* (asks for a reason) → *Reopen*.
7. Run `low-risk` → no incident. Run `port-scan`, `phishing`, `ransomware`, `c2-beacon`, `privesc`, `persistence` → one category each; Reports → *Download Navigator layer* lists only those techniques.
8. Run `repeat-attack` (new IP, same host/user) after approving step 5 → both incidents show **POSSIBLE INDICATOR CHANGE**.
9. Ingestion Center → upload `tests\fixtures\auth.log` → preview → *Process* → import history shows events and 1 incident linked to the import; upload it again → "already imported" warning, 0 new events.
10. Hosts & Sources → create a source → run the agent with `--file` on a text file you append sshd lines to → status **Connected**, events counted, incident origin `live`.
11. Stop with Ctrl+C, start again → incidents, actions, reports and sources are still there.
12. Settings → Demo reset (or `socshield.py reset --yes`) to start clean.

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q          # unit + API + workflow + 3-service HTTP end-to-end
```
`tests/test_e2e_http.py` starts the three services as real processes and drives login → simulate → approve →
runner adapter → PDF → Wazuh webhook → live agent → upload → restart → persistence.
Optional UI smoke test (drives the real UI in jsdom): `npm install jsdom` then
`node tests/ui/ui_smoke.mjs http://127.0.0.1:8080 <admin-password>`.

## Repository layout

```
portal/        FastAPI portal: pipeline, parsers, detectors, scoring, incidents, playbooks, auth, UI (templates/, static/)
risk-engine/   threat-intel adapters + TI scoring service (contract v1.1)
playbooks/     playbook runner: Wazuh/Shuffle webhook, simulators, iptables backend
reports/       PDF incident report generator      dashboards/  ATT&CK Navigator layer builder
wazuh-rules/   Wazuh rule + integration templates (rendered from .env)
scripts/       socshield.py launcher, run_local.ps1, collector/socshield_agent.py, simulators, schema export
docs/          ARCHITECTURE, DETECTION, DEPLOYMENT, CONTRACTS (+ JSON Schemas), ROADMAP, CHANGELOG
tests/         pytest suite, fixtures (sample logs), ui/ smoke test
```

## Fixed demo password (local demonstrations)

`ADMIN_PASSWORD` in `.env` is read **only when the database has no users yet** (first start). After that, the
stored password hash is used and nothing resets it on restart. To set a known password explicitly:

```powershell
# stop the stack first (Ctrl+C), then, from the project folder:
.\.venv\Scripts\python.exe scripts\socshield.py set-admin-password            # prompts twice, nothing is echoed
.\.venv\Scripts\python.exe scripts\socshield.py run
```

The password must be at least 12 characters with upper- and lower-case letters and a digit. The command signs out
existing sessions for that user, clears any lockout, deletes the stale `data\initial_admin_password.txt` and writes
an audit entry. To take the value from `.env` instead of a prompt, put `ADMIN_PASSWORD=...` in `.env` and run
`scripts\socshield.py set-admin-password --from-env`. `.env` and `data/` are git-ignored; never commit them, and use a
password you do not use anywhere else. Sessions are stored in the database, so they survive a service restart
until they expire (`SESSION_HOURS`) or you sign out.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `UnicodeDecodeError … charmap` | fixed; if you patched files yourself, keep `encoding="utf-8"` (the test suite enforces it) |
| Simulate shows "playbook runner unreachable" | start all services with `scripts\socshield.py run`; check `socshield.py status` |
| Requests to localhost hang behind a corporate proxy | the launcher sets `NO_PROXY=localhost,127.0.0.1`; internal calls ignore system proxies |
| Can't sign in | first-run password is in `data\initial_admin_password.txt`, or set one with `scripts\socshield.py set-admin-password`; 5 failures lock the account for 15 min (setting the password clears the lock) |
| Port already in use | change `PORTAL_PORT` / `RISK_ENGINE_PORT` / `PLAYBOOK_RUNNER_PORT` in `.env` |
| Agent: "Access is denied" on Security | run the agent from an elevated prompt or as a service account with Event Log Readers rights |
| Upload rejected | allowed: .log .txt .json .jsonl .csv up to `MAX_UPLOAD_MB` (25 MB); binary files are refused |

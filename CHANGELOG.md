# Changelog

## 2.1.0 — 2026-11-02
### Changed
- Rebranded the visible product to **Sentinel Core — Automated Threat Detection and Response** (UI, page title, login, PDF reports, ATT&CK Navigator layer name, service titles, launcher output, README/docs). Internal package names, API routes, the `X-SOCShield-Token` header, the session cookie name and database fields are unchanged for compatibility.
- New Enterprise Light theme (light grey background, white panels, navy sidebar, blue accent, severity colours reserved for status), centralised as CSS variables in `portal/static/style.css`.
- Overview: six KPI tiles (total, open, high/critical open, events, ingestion errors, pending approvals), a trend chart with axis, legend and per-day tooltips, and a response-adapter label in the header (mock mode stays visible).
- Removed the decorative environment ("DEMO") badge from the sidebar; mock / dry-run / not-enforced labels are unchanged.
### Added
- `scripts/socshield.py set-admin-password [--from-env] [--username]`: explicit password change for an existing user (policy-checked, never echoed, revokes that user's sessions, clears lockout, audited).
- Keyboard access for clickable rows, cards and the upload drop zone; visible focus rings; skip link; ARIA roles for dialog, toast and login errors.

## 2.0.0 — 2026-10-28
### Fixed
- Windows crash `UnicodeDecodeError: 'charmap' codec can't decode byte 0x9d`: all text I/O now uses explicit UTF-8 (portal template, outbox, blocklist, logs, PDFs, scripts); a test fails if any unencoded text read/write returns.
- "Simulate SSH brute force" 500: besides the template decode, the button depended on `PLAYBOOK_RUNNER_URL` being set and on localhost traffic bypassing system proxies; internal HTTP calls now use `trust_env=False`, the launcher configures URLs, and runner errors are returned as clear 502/503 messages.
- `.env` values like `KEY=   # comment` were read as the comment text by local tooling.
### Added
- Shared ingestion pipeline (live agent, Wazuh, uploads, simulator) with normalized event model, dedup, correlation, SQLite migrations.
- Upload & analyze (.log/.txt/.json/.jsonl/.csv) with preview, format detection/override, timezone, progress, history, duplicate handling.
- Seven detection categories with documented thresholds and tests; severity/confidence/risk scoring; investigation assistant.
- Playbook engine (dry run, approvals, auto-containment policy, retries, idempotency, expiry, rollback, verify, recurrence/IP-change tracking) with mock, runner (iptables) and Wazuh adapters.
- Authentication (scrypt, sessions, CSRF, roles, lockout, rate limiting), audit log, org-scoped data model.
- Full SPA UI (9 pages), PDF v2 report, Navigator layer from fired techniques only, metrics (MTTD/MTTA/MTTR).
- Cross-platform launcher (`scripts/socshield.py`, `run_local.ps1`), collector agent, hardened Docker (non-root, read-only).
### Changed / removed (with reasons)
- Playbook runner no longer creates incidents itself (`ssh_bruteforce.py`, `actions/risk.py`, `actions/slack.py`, `actions/portal.py` removed): that logic now lives once in the portal pipeline so every input path is handled identically and duplicates correlate. The runner keeps the Shuffle webhook, simulators and iptables.
- Default demo IPs moved to RFC 5737 documentation ranges (203.0.113.0/24, 198.51.100.0/24).
- `ENRICHMENT_MODE=auto` without keys now reports sources as *not configured* instead of silently using mock data; mock requires `ENRICHMENT_MODE=mock` (the demo default) and is labelled Mock.
- Risk contract 1.0 → 1.1 and incident model 1.0 → 1.1 (additive).

## 1.0.0 — 2026-10-27
Initial scaffold: risk engine, portal, SSH brute-force playbook in mock mode.

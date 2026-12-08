# Architecture

```
            ┌──────────────── playbook-runner :8082 ───────────────┐
 Wazuh ───► │ /hooks/shuffle (token)   /simulate/{scenario}        │
            │ /actions/block_ip|unblock_ip|verify_block (iptables) │
            └───────────┬───────────────────────────▲──────────────┘
                        │ service token              │ RunnerAdapter
                        ▼                            │
 agent ───► ┌──────────────────────── portal :8080 ─┴─────────────────────────────┐
 (token)    │ ingest API ─► parsers ─► NormalizedEvent ─► dedup/store (events)     │
 upload ──► │   ─► detectors (7) ─► correlation ─► scoring ─► incidents            │
 browser ─► │   ─► alerting policy (W1: notify/ticket/PDF) ─► playbook engine (W2) │
            │   ─► response adapters (mock | runner | wazuh) ─► recurrence tracker │
            │ auth/RBAC/CSRF · audit_log · metrics · UI (templates/, static/)      │
            └──────────────┬────────────────────────────────────────────────────────┘
                           │ /enrich (only indicators, never log lines)
                           ▼
                 risk-engine :8081  VirusTotal · AbuseIPDB · URLhaus (mock | live | not configured)
```

## Decisions and trade-offs
* **One pipeline in the portal.** v1.0 had the runner score alerts and create incidents directly. That made uploads, live
  events and simulations take different paths and allowed duplicate tickets. v2 moves detection, scoring, incidents and
  playbook decisions into one pipeline (`portal/socportal/pipeline.py`); the runner keeps what must sit near the host or
  the SIEM (webhook intake, iptables). Removed runner modules (`ssh_bruteforce.py`, `actions/{risk,slack,portal}.py`) were
  superseded by `pipeline.py`, `incidents.py`, `responders.py` (documented in CHANGELOG).
* **Risk engine reused** as the threat-intel adapter service (contract v1.1 is additive: modes `local`/`unconfigured`).
  Incident risk is computed by `scoring.py`, which treats TI as one factor among six.
* **SQLite + migrations** (`db.py`). Numbered, append-only; migration 1 is the original v1.0 table so old data upgrades in place.
* **No framework on the front end.** Vanilla JS SPA with hash routing; strict CSP (`script-src 'self'`, no inline styles/scripts).
* **Pure detectors.** Rules are functions of events + thresholds + org context, enabling dry-run testing and boundary tests.
* **Honest response layer.** `AdapterResult.enforced` is true only for adapter-confirmed enforcement; the mock adapter can
  never set it. Disruptive actions need approval by default.

## Data model (SQLite)
`orgs, users, sessions, sources, imports, events, incident_events, incidents (JSON body + indexed columns), ingest_errors,
rule_config, settings_kv, playbook_config, playbook_runs, response_actions, approvals, audit_log, schema_version`.
Every table has `org_id`. JSON Schemas: `docs/contracts/`.

## Playbook state machine
`running → awaiting_approval → running → succeeded | partial | failed`; `dry_run_completed`; `rejected`; `expired`.
Steps: validate → collect_evidence → enrich → evaluate_risk → notify → contain → report.

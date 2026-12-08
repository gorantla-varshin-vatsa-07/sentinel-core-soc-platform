# Contracts

Change policy: **additive, optional fields only** — never rename, remove or retype. Bump the minor version, run
`python scripts/export_schemas.py`, keep `tests/test_contract.py` green. JSON Schemas: `docs/contracts/`.

| Contract | Version | File | Notes |
|---|---|---|---|
| Risk engine (threat intel) | 1.1 | `risk-engine/riskengine/contract.py` | input `{ioc, enrichment_results}` → output `{ioc, enrichment_results, score, verdict, reason}`. 1.1 adds `EnrichmentResult.mode` values `local` and `unconfigured`. |
| Incident | 1.1 | `portal/socportal/models.py` | required: `id, type, severity, attack_id, status, timeline, iocs, report_path`. 1.1 adds detection/correlation fields (`category, rule_id, rule_version, confidence, risk_factors, evidence, first_seen, last_seen, detected_at, acknowledged_at, contained_at, closed_at, hosts, users, event_count, correlation_key, origin, import_ids, source_ids, threat_intel, assignee, notes, checklist, closure_reason, outcome, org_id`) and statuses `acknowledged`, `escalated`. `attack_id` may be `""` when evidence does not justify a technique. `IncidentIOC.blocked` is true only for adapter-confirmed enforcement. |
| Normalized event | 1.0 | `portal/socportal/events.py` | `ts` (UTC), `origin` (live/import/simulation), `source_type`, `source_id`/`import_id`, host, os, user, src/dst ip+port, protocol, `category`, `action` (controlled vocabulary), `outcome`, process, command_line, file_path, target, url, domain, raw (≤4 KB), parser + parser_version. |

Risk-engine endpoints: `POST /enrich {ioc}`, `POST /score <RiskInput>`, `POST /assess {ioc}`, `GET /health`.
Verdicts: malicious ≥ `RISK_MALICIOUS_THRESHOLD` (70), suspicious ≥ `RISK_SUSPICIOUS_THRESHOLD` (40).

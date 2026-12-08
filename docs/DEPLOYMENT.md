# Deployment guide

## 1. Local (Windows / macOS / Linux, no Docker)
See the README quick start. The launcher `scripts/socshield.py` reads `.env`, replaces container paths with `./data`,
binds to `BIND_HOST` (127.0.0.1), sets `PYTHONUTF8=1` and `NO_PROXY=localhost,127.0.0.1`, starts the three services and
waits for `/health`. Data: `data/incidents.db` (SQLite, WAL), `data/uploads/`, `data/slack_outbox.jsonl`,
`reports/output/*.pdf`. Reset: `python scripts/socshield.py reset --yes`.

## 2. Docker Compose
```bash
cp .env.example .env              # set WEBHOOK_SHARED_SECRET (and ADMIN_PASSWORD if you prefer)
docker compose up -d --build
docker compose ps                 # all services "healthy"
docker compose exec portal cat /data/initial_admin_password.txt
```
* Portal is published on `127.0.0.1:8080`, the runner on `127.0.0.1:8082` (for a Wazuh manager on the same host); the risk
  engine is internal only. For remote access put a TLS reverse proxy (Caddy/nginx/Traefik) in front of the portal and set
  `SESSION_COOKIE_SECURE=true`, `PORTAL_PUBLIC_URL=https://…`.
* Containers: non-root UID 10001, read-only root FS, `cap_drop: ALL`, `no-new-privileges`.
* Persistent data: named volumes `socshield-data` (DB, uploads, outbox), `socshield-reports`, `socshield-layers`.
  Backup: `docker compose exec portal sqlite3 /data/incidents.db ".backup /data/backup.db"` (or stop and copy the volume).
* Logs: `docker compose logs -f portal playbook-runner`. Health: `/health` (liveness) and `/health/ready` (DB + modes).
* Shutdown: `docker compose down` (keeps data) · wipe: `docker compose down -v`.

## 3. Configuration reference
Every variable is documented inline in `.env.example`. Secrets (API keys, webhooks, `WEBHOOK_SHARED_SECRET`,
`ADMIN_PASSWORD`) live only in `.env` / your secret store; the API never returns them and the UI only shows
"configured / not configured".

## 4. Live sources
### Sentinel Core agent (`scripts/collector/socshield_agent.py`, Python stdlib only)
1. Portal → Hosts & Sources → *Create & get token* (token shown once, stored hashed; *Rotate token* any time).
2. Linux: `sudo python3 socshield_agent.py --server https://soc.example.com --token sss_… --file /var/log/auth.log --file /var/log/kern.log`
   (`/var/log/secure` on RHEL). Run it under systemd for persistence.
3. Windows (elevated): `python socshield_agent.py --server https://soc.example.com --token sss_… --windows-channel Security --windows-channel System --windows-channel "Microsoft-Windows-Sysmon/Operational"`.
   Install Sysmon with a config that logs events 1, 3, 11, 13, 22 for ransomware/C2/persistence coverage. Run as a
   scheduled task or NSSM service under an account in *Event Log Readers*.
4. The agent sends heartbeats every `--interval` seconds; read positions advance only after the server accepts a batch.

### Wazuh
* Easiest: Wazuh's built-in `shuffle` integration pointed at the runner. Render the snippet with
  `python scripts/render_wazuh_config.py` (uses `SHUFFLE_WEBHOOK_URL`, which includes `?token=<WEBHOOK_SHARED_SECRET>`), paste
  `wazuh-rules/ossec_integration.xml` into `ossec.conf` and `wazuh-rules/local_rules.xml` into `local_rules.xml`, restart the manager.
* Alternative: create a *Wazuh integration* source in the portal and post alerts to `https://soc/api/ingest/wazuh?token=<source token>`.
* Sentinel Core expands frequency alerts (`previous_output`) back into individual events so its own detectors and correlation apply.
* Status: implemented and tested with synthetic Wazuh-format alerts; **not yet tested against a live Wazuh manager**.

## 5. Response adapters (real containment) — read before enabling
Default: `RESPONSE_ADAPTER=mock` — records intended actions, changes nothing, always reported as "not enforced".

| Adapter | What it does | Requirements |
|---|---|---|
| `runner` | portal → playbook-runner `/actions/block_ip` → iptables chain `IPTABLES_CHAIN`; verify (`iptables -C`) and unblock on rollback/expiry | `IPTABLES_MODE=live`, Linux host, runner with `network_mode: host`, `cap_add: [NET_ADMIN, NET_RAW]`, `user: "0:0"` (see compose comments). With `IPTABLES_MODE=mock` the runner only records commands. |
| `wazuh` | Wazuh API `PUT /active-response` with `!firewall-drop` | `WAZUH_API_URL/USERNAME/PASSWORD`; expiry handled by the AR timeout in ossec.conf. **Untested against a real manager.** |

Safeguards that always apply: `BLOCK_ALLOWLIST` (RFC1918/loopback by default) is never blocked; approvals are required
unless an admin disables them or enables *auto-containment* for a playbook with minimum risk **and** confidence; every
block has a TTL (`block_ttl_minutes`) and is rolled back automatically by the maintenance loop; every step is audited.
Blocking one IP does not prevent attacks from other addresses — Sentinel Core flags recurrence and indicator changes so an
analyst can respond.

## 6. Notifications, ticketing, AI
* Slack: `SLACK_WEBHOOK_URL` (otherwise the portal's mock outbox, visible in the UI).
* Ticketing: `TICKETING_WEBHOOK_URL` (generic JSON) or `JIRA_URL/JIRA_EMAIL/JIRA_API_TOKEN/JIRA_PROJECT`.
* AI assistant: `LLM_API_URL` + `LLM_API_KEY` (OpenAI-compatible). Only the incident summary is sent unless
  `LLM_SEND_RAW_EVENTS=true`. Output is labelled AI-generated and can never trigger actions.

## 7. Scaling path (PostgreSQL)
SQLite (WAL) suits a single node and small teams. The SQL in `portal/socportal/db.py` is portable except
`INSERT OR IGNORE`/`INSERT OR REPLACE` (→ `ON CONFLICT … DO NOTHING/UPDATE`), `AUTOINCREMENT` (→ `GENERATED … AS IDENTITY`)
and `json_extract` (→ `->>`). Plan: introduce a driver abstraction in `Database`, port the migration list, keep org_id
on every table, move the maintenance loop to a single worker. Not implemented yet.

## 8. Security checklist for production
Change `WEBHOOK_SHARED_SECRET`; set `ADMIN_PASSWORD` or delete `initial_admin_password.txt` after first login; serve
over HTTPS with `SESSION_COOKIE_SECURE=true`; keep ports on 127.0.0.1 behind the proxy; create named analyst accounts
(no shared admin); review `APPROVER_ROLES`; back up the data volume; set `EVENT_RETENTION_DAYS`.

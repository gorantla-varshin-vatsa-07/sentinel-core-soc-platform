# Detection, scoring and tuning

All detectors live in `portal/socportal/detectors.py`. Each is a pure function over normalized events
(`portal/socportal/events.py`), so it can be unit-tested and dry-run from **Detection Rules → Test with sample**
(nothing is stored or triggered). Thresholds are editable per organisation (admin, audited) and persist in
`rule_config`. A rule only fires when its telemetry exists: Sentinel Core never infers phishing from SSH logs.

ATT&CK techniques are assigned **per finding from the evidence that matched**. When the evidence does not justify a
technique (e.g. a mass file-modify burst without encryption traits) the incident is created with no technique and
says so.

| ID | Category | Telemetry required | Logic (defaults) | ATT&CK | Severity / confidence |
|---|---|---|---|---|---|
| SOC-BF-001 v1.1 | Brute force & spraying | sshd auth.log/secure, Windows 4625/4624, Wazuh auth alerts, any JSON/CSV auth log | ≥ `failure_threshold` (10) failures from one source in any `window_seconds` (300) window; spraying when ≥ `spray_user_threshold` (5) distinct accounts; success from the same source after the burst = compromise | T1110.001 / T1110.003 | medium → high (≥3× threshold or privileged account) → **critical** on success-after-failures; confidence 55–95 |
| SOC-NET-001 v1.0 | Port scan / host sweep | iptables/nftables kernel log, WFP 5156/5157, Sysmon 3, firewall/flow JSON/CSV | ≥ `port_threshold` (15) distinct ports on one host, or ≥ `host_threshold` (10) hosts on one port, within `window_seconds` (60) | T1046 | medium for external sources, **high** for internal sources (possible foothold) |
| SOC-PHISH-001 v1.0 | Phishing / malicious URL | mail-gateway, proxy, DNS, click logs with `url`/`domain`; Sysmon 22 | indicator-blocklist match, **or** URL heuristics ≥ `heuristic_threshold` (2) (lure words, high-abuse TLD, punycode, raw IP, `@`, deep subdomains) delivered by email | T1566.002 with email evidence; T1204.001 for click/proxy only; none otherwise | high = known-bad + click; confidence 85 for indicators, ≤75 heuristic |
| SOC-RANSOM-001 v1.0 | Ransomware-like file activity | Sysmon 1/2/11/23/26, EDR/file-integrity JSON | ≥ `file_event_threshold` (100) file events by one process in `window_seconds` (60); strong when ≥ `extension_ratio` (50 %) encryption-style extensions or ransom-note files | T1486 only with strong evidence | medium (volume only, unmapped) → high → critical with recovery tampering |
| SOC-RANSOM-002 v1.0 | Recovery tampering | process creation with command line (Sysmon 1 / 4688) | `vssadmin delete shadows`, `wmic shadowcopy delete`, `bcdedit recoveryenabled no`, `wbadmin delete` | T1490 | high / 85 |
| SOC-C2-001 v1.0 | Beaconing / known-bad outbound | firewall/flow, Sysmon 3, proxy, DNS | ≥ `min_connections` (8) to one external destination with mean interval ≥ `min_interval_seconds` (10) and jitter (CV) ≤ `max_jitter` (0.15) — **heuristic**; or destination on the indicator blocklist — **indicator** | T1071.001 (80/443/8080), T1071.004 (53), else T1071 | medium heuristic, high indicator; basis shown in evidence |
| SOC-PRIV-001/002/003 v1.0 | Privilege escalation | Linux useradd/usermod/sudo; Windows 4720/4728/4732/4756 | added to a privileged group (Administrators, Domain Admins, sudo, wheel…), high when the account was created within `window_seconds` (600); ≥ `sudo_failure_threshold` (3) sudo failures; root shell / sensitive sudo by someone not in *expected administrators* | T1098, T1548.003 | medium/high; expected admins are ignored |
| SOC-PERS-001 v1.0 | Suspicious persistence | Windows 7045/4697/4698, Sysmon 12/13/11 (Run keys, Startup folder), systemd/cron syslog | new service / task / run key whose command runs from temp/user-writable paths or uses LOLBins / download-and-execute | T1547.001, T1543.003, T1543.002, T1053.005, T1053.003 | medium (1 trait) / high (2 traits); `report_all_new_persistence=1` also reports benign-looking items as low |

### False positives and tuning
* **Brute force:** NAT/VPN egress, scanners, stale service passwords → raise `failure_threshold`, add scanners to *Settings → scanner allowlist*.
* **Port scan:** vulnerability scanners, monitoring, service discovery → scanner allowlist, raise thresholds.
* **Phishing:** tracking links and new-TLD marketing → raise `heuristic_threshold` or set `require_click_for_heuristic=1`; keep the indicator blocklist current.
* **Ransomware:** backup jobs, compilers, sync clients → raise `file_event_threshold` on build/file servers.
* **C2:** updaters, telemetry, NTP beacon by design → raise `min_interval_seconds`, exclude known-good destinations upstream.
* **Privilege:** IT onboarding and config management → list expected administrators.
* **Persistence:** installers → keep `report_all_new_persistence=0`.

## Correlation and duplicates
* Every event gets a SHA-256 dedup hash (raw record, or key fields when no raw record exists); the same record ingested
  again is counted as a duplicate and never re-detected.
* A finding's correlation key is `rule_id:entity` (source IP, host:account, host:process…). While an incident with that key
  is open and its last activity is within `CORRELATION_WINDOW_SECONDS` (3600), new evidence **updates** it (event count,
  last seen, severity can only rise, risk recomputed) instead of opening a new ticket.
* Playbooks are idempotent per `playbook:incident:severity`: repeated events never re-run a playbook unless the incident escalates.

## Severity, confidence, risk (`portal/socportal/scoring.py`)
* **Severity = impact.** Detector rating → *critical* on proven compromise → +1 level for high/critical assets
  (Settings → asset criticality, or the source's criticality) → +1 when a privileged account is targeted.
* **Confidence = evidence strength (0–100).** Detector confidence, +10 only for **live** threat intel that says malicious
  (mock intel never changes confidence), +5 when the same entity had incidents in the last 30 days.
* **Risk = prioritisation (0–100).** `Σ factor × weight` over severity (25/50/75/100), confidence, asset criticality,
  event volume (log-scaled to `RISK_VOLUME_SATURATION`), threat intel (max provider hint) and history, plus 15 for compromise.
  Weights: `RISK_W_SEVERITY` .30, `RISK_W_CONFIDENCE` .25, `RISK_W_ASSET` .15, `RISK_W_VOLUME` .10, `RISK_W_THREAT_INTEL` .15,
  `RISK_W_HISTORY` .05. A factor with no data (e.g. no threat intel) has its weight redistributed; the UI and PDF show every factor.
* **Workflow 1 alerting:** incidents at or above `ALERT_MIN_SEVERITY` (high) notify (Slack or mock outbox), open an
  external ticket if configured, and get a PDF — once per severity level.

## Metrics
MTTD = `detected_at − first_seen` (live and simulated incidents only; imports are historical). MTTA = `acknowledged_at −
detected_at`. MTTR = `(contained_at or closed_at) − detected_at`. No improvement percentage is claimed.

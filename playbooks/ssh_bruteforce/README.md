# PB-BF-001 — Brute-force response (T1110)

Trigger: incident category `brute_force`, severity ≥ medium, confidence ≥ 50 (detector SOC-BF-001).
Steps: validate → collect evidence → enrich (TI) → evaluate risk → notify → contain (`block_ip` source, approval
required by default, TTL 60 min, allowlist enforced) → PDF report. Recurrence from a blocked IP and new source IPs
hitting the same host/accounts are flagged on the incident and notified.

Inputs that reach it: Wazuh (`sample_alert.json` via `/hooks/shuffle`), the live agent, uploaded auth logs, or the
`ssh-bruteforce` simulator. `shuffle_workflow.json` is an optional Shuffle template that forwards the Wazuh alert to the
runner's `/hooks/shuffle` (export formats differ between Shuffle versions — re-import and adjust).
Engine and policy: `portal/socportal/playbooks.py`; configure in the UI under Playbooks.

# Roadmap

Done in v2.0: see CHANGELOG. Next, in priority order:
1. Validate against real infrastructure: live Wazuh manager, real VirusTotal/AbuseIPDB/URLhaus keys, Slack, Jira, a Windows host running the agent, iptables live mode on a Linux host.
2. PostgreSQL driver behind `Database` (see DEPLOYMENT §7) and a background worker for large imports.
3. Organisation management UI + per-org admin; SSO/OIDC; API tokens for automation.
4. More parsers: AWS CloudTrail, Azure AD sign-ins, Google Workspace, nginx/Apache access logs, Zeek.
5. Real adapters for `disable_account` (AD/Entra/Okta), `isolate_host` (EDR), `block_domain` (DNS filter).
6. Detection content: impossible travel, MFA fatigue, data exfiltration volume, lateral movement (4624 type 3 fan-out).
7. Kibana/Wazuh dashboards export; scheduled PDF summaries.

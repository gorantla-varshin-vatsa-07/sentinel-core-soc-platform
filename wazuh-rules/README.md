# wazuh-rules

| Rule | Level | Fires when | ATT&CK | Playbook |
|---|---|---|---|---|
| 100101 | 12 | ≥ `SSH_BRUTEFORCE_FREQUENCY` failed passwords (5760) from one IP within `SSH_BRUTEFORCE_TIMEFRAME`s | T1110.001 | ssh_bruteforce |
| 100102 | 10 | same, against invalid users (5710) | T1110 | ssh_bruteforce |

Built-in Wazuh rules 5712 and 5763 (sshd brute force) are also routed to the playbook via `SSH_BRUTEFORCE_RULE_IDS`.

```bash
python scripts/render_wazuh_config.py        # writes local_rules.xml + ossec_integration.xml from .env
docker cp wazuh-rules/local_rules.xml wazuh.manager:/var/ossec/etc/rules/local_rules.xml
# paste ossec_integration.xml into ossec.conf, then restart the manager
/var/ossec/bin/wazuh-logtest                 # paste 8+ "Failed password" lines to verify 100101 fires
```
Rendered files (`local_rules.xml`, `ossec_integration.xml`) are git-ignored because they contain your environment.

# Controlled validation cases

Only perform these tests on systems you own or are authorized to administer.

1. **Data-source connectivity:** Dashboard shows both sources connected. Check alerts and devices API responses; verify the device records match NetAlertX.
2. **Endpoint collection:** Produce a normal login or ordinary administrative activity on your own enrolled endpoint. Verify its event in Wazuh and then SentinelAI. Event arrival depends on collection rules and indexing latency.
3. **Controlled authentication failure:** On your own Ubuntu console, run sudo -k then sudo -v, deliberately enter one incorrect password, then Ctrl+C if it asks again. Do not repeat failures or use real accounts you are not authorized to access. Run sudo whoami with correct credentials if needed to restore your sudo session. Check local journal using sudo journalctl -t sudo --since "10 minutes ago" --no-pager.
4. **Correlation:** In Wazuh Threat Hunting, set last 15 minutes, filter by agent.name and inspect events. In the original lab rules 5401 (failed sudo level 5, T1548.003) and 5503 (PAM login failed level 5, T1110.001) were detected. Your rules/config can differ: verify locally. One incorrect password is not proof of brute force.
5. **UI filter:** Set minimum level 5+. Confirm a matching record appears with its description, endpoint, level and MITRE IDs. Compare samples from the same query scope.
6. **AI privacy and report:** Check /analysis-preview?min_level=5. Confirm only aggregate counts and static rule descriptions/mappings. Click Generate AI report. Verify severity 0–6 Low, 7–11 Medium, 12–14 High, 15–16 Critical; dates and counts; distinction between rule mappings and confirmed attacks. The model receives at most 50 recent matching alerts.
7. **Export:** Download the report (.md). Verify the file opens, contains the report and a human-review disclaimer. Never publish real logs or identifiers without authorization/sanitization.
8. **Offline demo:** Restart using --demo, disconnect network if dependencies are installed, verify data, filtering, demo label and export. Never present the demo as live detection.

The original lab validated the live dashboard, AI report and export. New users should record versions, expected/actual outcomes and any discrepancies from their own deployment.

## Defender and built-in correlation validation

Use [Defender validation](defender-validation.md) for the live, harmless EICAR scenario. Original lab evidence: Defender event 1116, Wazuh native rule 62123 level 12, and the resulting High alert in SentinelAI. The enriched AI report recognized the test signature. Remediation was not independently verified.

For rule-engine testing without real attacks, on your Ubuntu manager use `sudo /var/ossec/bin/wazuh-logtest`. Paste one synthetic message from the examples below; exit with Ctrl+C. To test correlation in one isolated session, pipe eight example messages:

```bash
for i in $(seq 1 8); do
  printf '%s\n' 'Dec 17 20:40:00 demo-server sshd[12345]: Failed password for demo-user from 192.0.2.20 port 54321 ssh2'
done | sudo /var/ossec/bin/wazuh-logtest
```

A single event matched rule 5760 (level 5), and eight test messages matched 5763 (level 10) in the original 4.14.11 rule-engine test. These are synthetic log messages with a documentation-reserved IP; no actual SSH login or attack is executed. For high-level historical signature recognition:

```bash
printf '%s\n' 'Dec 17 20:45:00 demo-server sshd[12345]: fatal: buffer_get_string: bad string' | sudo /var/ossec/bin/wazuh-logtest
```

The installed native rule 5707 matched level 14 in the original rule-engine test. This does not demonstrate exploitation of OpenSSH or a live indexed alert. Logtest normally does not populate the live dashboard. Do not inject fake production logs, change native rule severity for a screenshot, or test an actual exploit. A zero Critical count is normal when no critical event is observed.

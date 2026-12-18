# Windows Defender onboarding and safe end-to-end validation

Use an enrolled Windows endpoint you administer, preferably a disposable lab VM. Do not use actual malware, disable protection, bypass browser warnings, add exclusions or restore quarantined files to demonstrate detections.

## 1. Verify Defender and configure event collection

In **Windows PowerShell as administrator**, not Ubuntu SSH:

```powershell
Get-Service WazuhSvc
Get-MpComputerStatus | Select-Object AntivirusEnabled, RealTimeProtectionEnabled, AMServiceEnabled
Get-WinEvent -ListLog 'Microsoft-Windows-Windows Defender/Operational'
Select-String -Path 'C:\Program Files (x86)\ossec-agent\ossec.conf' -Pattern 'Windows Defender' -Context 2,3
```

If the channel is missing from the agent configuration, first make a backup and open the existing file:

```powershell
Copy-Item 'C:\Program Files (x86)\ossec-agent\ossec.conf' 'C:\Program Files (x86)\ossec-agent\ossec.conf.bak'
notepad 'C:\Program Files (x86)\ossec-agent\ossec.conf'
```

Add this block **inside an existing** `<ossec_config>` section, before its closing tag, not after it. Do not duplicate it if already present.

```xml
<localfile>
  <location>Microsoft-Windows-Windows Defender/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

Save, then:

```powershell
Restart-Service WazuhSvc
Get-Service WazuhSvc
Get-Content 'C:\Program Files (x86)\ossec-agent\ossec.log' -Tail 100 | Select-String 'Defender|ERROR'
```

Expect a channel analysis/collection message. Verify the agent is Active in Wazuh. On Ubuntu manager: `sudo /var/ossec/bin/agent_control -l`.

## 2. Generate a benign antivirus detection

Follow Microsoft's [official EICAR antivirus test](https://learn.microsoft.com/en-us/defender-endpoint/validate-antimalware#windows). The test signature is non-malicious but intentionally detected, so it is not included in this repository. Leave Defender active. Follow your organization's authorization policy.

In your local Windows lab only, save the standard test string specified by Microsoft into a plain-text file named `eicar-test.txt` using Notepad. Allow Defender to handle it; if blocked or quarantined, do not bypass it. If the test fails, investigate protection and logging rather than lowering security settings.

Check the latest events:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName='Microsoft-Windows-Windows Defender/Operational'
    Id=1116,1117
    StartTime=(Get-Date).AddMinutes(-15)
} -MaxEvents 10 | Format-List TimeCreated,Id,Message
```

1116 = detection, 1117 = action taken (inspect actual action and outcome; an Allow action is not remediation). Also review Windows Security > Virus & threat protection > Protection history. "No matching events" means this test is not yet confirmed; do not claim detection.

## 3. Verify native Wazuh alert

On the Ubuntu manager, independently verify the installed rule:

```bash
sudo grep -r -A 10 'id="62123"' /var/ossec/ruleset/rules/
sudo grep '"id":"62123"' /var/ossec/logs/alerts/alerts.json | tail -1
```

The original Wazuh 4.14.11 rule 62123 assigned level 12 to Defender event 1116, with threat and process details under `data.win.eventdata`. This was an original rule, not a severity override. Raw logs can expose user identities and private paths; don't publish them.

In Wazuh Threat Hunting filter `rule.id: 62123` and last 15 minutes, then inspect the alert. If manager log has it but indexer does not, check Filebeat and indexer.

## 4. Verify SentinelAI

- Dashboard: set minimum rule level 12+, refresh. Expect a High alert if indexed and within the latest 24 hours.
- Recent security alerts: inspect Threat name and File path, including process information. The expected test signature is `Virus:DOS/EICAR_Test_File`. Missing fields show a dash, not invented evidence.
- Swagger GET /alerts?min_level=12: check `defender` fields.
- GET /analysis-preview?min_level=12: expect a minimized test signature, an endpoint alias, possibly the allowlisted file/process basename, Defender severity and detection source; no full paths or actual host/user name. Remediation remains unverified.
- Generate AI report; verify severity stays High while investigation priority can be low if the test signature and authorization are established. Verify any remediation separately. Review the generated report; it is not a confirmed verdict.

Microsoft reference: [Defender event meanings](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus).

## 5. What this proves

This verifies the telemetry chain from Defender via the Wazuh agent, manager and indexer to the local API/dashboard, plus optional Gemini analysis. It proves that specific controlled test detection worked; it does not prove accuracy against all malware, nor that actual malware was present.

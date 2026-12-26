# Enroll Windows and Linux endpoints

Prerequisites: an active Wazuh 4.14 manager, authorized administrative access on each endpoint, and private network reachability to the manager. Use unique agent names.

1. Sign in to your Wazuh dashboard.
2. Open Agents management (or Agents), then Deploy new agent.
3. Choose the endpoint operating system and architecture. Enter your manager's reachable private IP or DNS name and a unique agent name.
4. Copy the generated installation command for your version and run it on the **target endpoint**, not the SOC server.
5. Start the agent if the generated instructions do not already do so.
   - Windows elevated PowerShell: `Start-Service WazuhSvc` and `Get-Service WazuhSvc`.
   - Linux: `sudo systemctl enable --now wazuh-agent` and `sudo systemctl is-active wazuh-agent`.
6. Check the manager UI for Active status, then Threat Hunting > Events.
7. Generate ordinary authorized activity (for example a normal local login). Refresh Wazuh and SentinelAI and compare alert endpoint names.

For Wazuh 4.14, TCP 1514 is typically the agent channel and TCP 1515 enrollment. Test from Windows using `Test-NetConnection YOUR_MANAGER_IP -Port 1514` and then port 1515, substituting a real address. Ubuntu manager local logs may already be visible under the manager's own agent identity; do not install a conflicting agent on the manager itself.

Use [Wazuh 4.14 Windows agent guide](https://documentation.wazuh.com/4.14/installation-guide/wazuh-agent/wazuh-agent-package-windows.html) and [Linux agent guide](https://documentation.wazuh.com/4.14/installation-guide/wazuh-agent/wazuh-agent-package-linux.html). The manager and agent versions should be compatible. Do not apply 5.x enrollment instructions to this 4.x setup.

If disconnected: check the manager address, agent service logs, network/firewall, duplicate agent name and version compatibility. Do not re-register or delete a working agent without checking the existing enrollment. Additional endpoints under the same indexer automatically appear in the app when they generate matching alerts.

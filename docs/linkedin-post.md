# Suggested LinkedIn post

I built **SentinelAI — an AI-assisted Security Operations Center (SOC) monitoring and analyst copilot** in my personal cybersecurity lab.

My goal was to go beyond displaying security alerts and build a workflow that helps an L1 analyst understand what happened, prioritize alerts and investigate with context.

**What I built:**
- Centralized Windows and Linux security monitoring using Wazuh and OpenSearch.
- Network asset discovery and inventory using NetAlertX.
- A local FastAPI dashboard for alert filtering, severity classification, endpoint monitoring and threat/file evidence.
- Grafana dashboards for security visualization.
- Gemini-powered investigation reports with alert prioritization, verified MITRE ATT&CK mappings, investigation steps, escalation guidance and human review.

**What I validated:** I generated a safe EICAR antivirus test on my Windows endpoint. Microsoft Defender detected the test file (Event ID 1116), Wazuh generated its native Level 12 alert (Rule 62123), and SentinelAI displayed the detection. The AI report recognized the test signature while distinguishing SIEM severity from investigation priority. I also validated authentication failure collection and tested SSH correlation rules separately using synthetic Wazuh logtest inputs.

No real malware was used, and no native severity levels were artificially increased.

The project helped me understand the full SOC workflow: telemetry collection, detection, alert enrichment, triage and human-reviewed investigation.

I've packaged the source code with a setup guide for running the lab with your own endpoints, Linux servers and authorized network assets. There's also an offline demo for exploring the interface without provisioning the monitoring stack.

GitHub: [insert your repository URL after publishing]

#CyberSecurity #SOCAnalyst #Wazuh #SIEM #ArtificialIntelligence #MITREATTACK #SecurityOperations

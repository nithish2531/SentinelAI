# Troubleshooting

| Symptom | Check |
| --- | --- |
| Dashboard not loading | Run from the folder containing main.py and dashboard.html, use http://127.0.0.1:8010/dashboard, verify Uvicorn running and port 8010 free. |
| Python package missing | Use the same venv Python for pip install and main.py; rerun dependency setup. If Python is unavailable install Python 3.11+. |
| Wazuh 401/403 | Verify indexer credentials and read-only role mapping (not the manager API credentials). |
| Wazuh TLS error | Confirm CA path, certificate expiration and host/SAN match. Do not skip validation; see Wazuh setup. |
| 9200 or 20212 unreachable | Keep the SSH tunnel open; verify service active on the remote host; check local port conflicts, host firewall and target address. |
| API refuses origin | Open the app using 127.0.0.1:8010 or localhost:8010, not a file URL or remote website. |
| Agent disconnected | Verify correct manager IP, agent service, private network reachability, 4.x TCP ports 1514/1515 and enrollment. |
| No alerts | Check Wazuh Threat Hunting first, select lower severity, verify timestamps/time sync and matching index pattern. |
| NetAlertX not discovering | Check actual subnet/interface, Linux Docker host networking, capabilities, service logs and authorized L2 reachability. |
| Unexpected NetAlertX API format | Check installed release's API docs. Compatible response has devices array; other schemas/pagination may require adapter changes. |
| NetAlertX 401 | Check API_TOKEN and Bearer authentication; regenerate only if needed (update dependent applications). |
| Gemini 502 | Check key, model availability, Internet, quota and billing settings; confirm deterministic demo still works. |
| Empty AI result | Lower the filter or generate authorized test activity. No matching records does not prove security. |
| Report is incomplete | Inspect original logs and retry with smaller/appropriate scope or model; do not treat a truncated or inaccurate report as a verdict. |
| Grafana cannot reach services | Data-source URLs are reached from the Grafana server, not the browser. Remap source if Grafana is on a different machine. |
| Windows script execution denied | Use the direct venv commands in README rather than changing machine-wide policy. |

Stop and report unexpected behavior instead of weakening network, TLS or credential controls. Record software versions when reporting issues; omit confidential data.

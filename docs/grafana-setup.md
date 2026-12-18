# Optional Grafana dashboard

The custom SentinelAI dashboard works without Grafana. This guide reconstructs the original separate Grafana view; a live export from the author's Grafana instance was not supplied.

Install Grafana using https://grafana.com/docs/grafana/latest/setup-grafana/installation/ (original lab ran Grafana on Windows). Install the OpenSearch and Infinity plugins via Administration > Plugins. If Grafana runs on another host/container, localhost refers to that host/container, not the browser: configure reachable private URLs accordingly.

## Wazuh-OpenSearch data source

In Connections > Data sources > Add new data source > OpenSearch:
- Name: Wazuh-OpenSearch.
- URL: https://127.0.0.1:9200 (after establishing the tunnel) or the TLS-certified private URL.
- Access: Server/backend.
- Basic authentication: read-only Wazuh indexer account and password.
- TLS: configure the Wazuh CA certificate and matching host names. Leave skip TLS verification off.
- Index: wazuh-alerts-*; pattern: No pattern; time field: timestamp.
- Retrieve actual version; PPL not needed. Use min interval 1m.
- Save & test; verify a Count query with Lucene query * in Explore.

Official plugin guide: https://grafana.com/docs/plugins/grafana-opensearch-datasource/latest/configure/

## Recreate panels

Create a dashboard named SOC Security Monitoring Dashboard, select a custom grid or compact auto grid; set time range last 24 hours. Choose Wazuh-OpenSearch for panels below.

| Panel | Visualization | Lucene | Query / settings |
| --- | --- | --- | --- |
| Total security alerts | Stat | * | Count; Date Histogram on timestamp; calculation Total; neutral color |
| Critical alerts | Stat | rule.level:[15 TO *] | Count; Date Histogram; Total |
| High alerts | Stat | rule.level:[12 TO 14] | Count; Date Histogram; Total |
| Medium alerts | Stat | rule.level:[7 TO 11] | Count; Date Histogram; Total |
| Low alerts | Stat | rule.level:[0 TO 6] | Count; Date Histogram; Total |
| Security alert trend | Time series | * | Count; Date Histogram on timestamp |
| Top triggered security rules | Bar chart | * | Count; replace date histogram with Terms on rule.description; order Top by Count; size 10; horizontal |
| Security alerts by endpoint | Pie / donut | * | Count; Terms on agent.name; Show All values; label Name and Percent |
| Recent security alerts | Table | * | Raw Data; size 50, descending; Organize fields by name: timestamp, agent.name, location, rule.description, rule.id, rule.level |

Use explicit query * rather than leaving it blank. For stat panels, consider consistent fixed neutral colors for total, blue for low, yellow medium, orange high and red critical; don't reuse the default count threshold 80 to imply severity. Disable graph sparklines if preferred.

## NetAlertX-Infinity data source

Add the Infinity data source.
- Allowed host: http://127.0.0.1:20212 via local tunnel.
- Authentication: Bearer token. Enter the token in secure configuration, not the panel JSON.
- Optional health check: GET http://127.0.0.1:20212/devices. Save & test.
- Add table panel Network Asset Inventory. Select Infinity, URL source, GET /devices, JSON, JSONata parser, rows/root devices.
- Select columns: devName (Device Name, string), devLastIP (IP Address, string), devMac (MAC Address, string), devType (Device Type, string), devVendor (Vendor, string), devPresentLastScan (Status, number).
- Status value mappings: 1 = Online; 0 = Offline. Unknown should remain unknown.
- Save.

Docs: https://grafana.com/docs/plugins/yesoreyeram-infinity-datasource/latest/configure/

If sharing an exported dashboard later, remove any hardcoded secrets or infrastructure identifiers, and remap data source UIDs when importing it. This repository intentionally supplies instructions instead of pretending a newly generated JSON file is the author's original exported dashboard.

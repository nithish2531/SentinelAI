# SentinelAI — AI-Assisted SOC Monitoring and Investigation Platform

Release 2.2.1 — enriched Defender evidence + full lab setup

A self-hosted training-lab project by Nithish Yendluri that integrates Wazuh endpoint monitoring, NetAlertX network discovery, OpenSearch alert retrieval, a local FastAPI dashboard, Grafana visualization, and Google Gemini assisted investigation.

The original lab used VMware Workstation, Ubuntu Server 24.04, a Windows workstation, Wazuh 4.14, Docker-hosted NetAlertX and Python 3.11. The core dashboard, alerts, network API, Gemini report and Markdown export were demonstrated in that lab. Windows Defender EICAR detection (event 1116, Wazuh rule 62123, level 12) was verified live through the dashboard; AI enrichment identified the harmless test signature. This repository packages that work with new installation guides, setup scripts and offline demo data. It is not an enterprise SOC product.

## Choose your installation

| Mode | What you need | Result |
| --- | --- | --- |
| Offline demo (fastest) | Python 3.11 or 3.12, dependency installation | Explore synthetic alerts, inventory and illustrative reports; no AI key or infrastructure needed |
| Existing infrastructure | Compatible Wazuh 4.14 indexer, NetAlertX API, Gemini key | Monitor your own endpoints and generate genuine Gemini reports |
| Full lab | Linux SOC server or VM, Windows/Linux endpoints, Docker, internet | Build and connect the full monitoring stack |

**Start with the demo if you are a recruiter or reviewer.** To monitor actual systems, use live mode. Cloning does not automatically install Wazuh agents or authorize access to remote networks.

## Architecture

```mermaid
flowchart TD
    W[Windows / Linux endpoints] -->|Wazuh agent telemetry| M[Wazuh manager]
    M -->|Alerts via Filebeat| I[Wazuh indexer]
    N[Authorized local network] --> A[NetAlertX / Docker]
    I -->|TLS + read-only account| F[SentinelAI FastAPI]
    A -->|Bearer token / private connection| F
    I --> G[Optional Grafana]
    A --> G
    F --> D[Local HTML dashboard]
    F -->|Sanitized sample, on demand| AI[Google Gemini API]
    AI --> F
    D --> H[Human analyst review]
```

## 1. Clone & run the offline demo

Prerequisites: Git and Python 3.11+ (3.11 is the original lab version; 3.12 is used for local smoke tests).

If you downloaded the ZIP, extract it and open a terminal in the folder containing `main.py`. If using GitHub, copy the repository's actual HTTPS clone URL and replace the example:

```bash
git clone https://github.com/nithish2531/SentinelAI.git
cd SentinelAI
```

### Windows PowerShell

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe main.py --demo
```

### Linux / macOS

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python main.py --demo
```

On Ubuntu, if venv creation fails, install `python3-venv` through your package manager. A dependency download is required the first time; after installation demo mode works without internet.

Open **http://127.0.0.1:8010/dashboard**. Use the level filter, refresh, generate a demo report and download the Markdown file. A banner explicitly identifies synthetic records. Demo mode never contacts Gemini or the monitoring services. Demo reports are deterministic illustrations, not AI outputs.

Optional helper scripts: run `scripts/setup.ps1` from PowerShell (subject to local execution policy) or `bash scripts/setup.sh` on Linux. They create a venv, install dependencies and create .env if missing; they do not modify remote servers or install the SOC stack. The manual commands above work without activating a venv.

Stop the server with Ctrl+C.

## 2. Live mode: set up your infrastructure

If you already have Wazuh 4.14 and NetAlertX with compatible APIs, skip the installation and start with the connection/account checks below.

### A. Set up the SOC server

For a small personal lab, use an Ubuntu Server 24.04 LTS VM with roughly 4 vCPUs, 8 GB RAM, 80 GB disk or more and a private network. Allow extra space for alert retention. VMware NAT was used in the original lab. NAT guests may be inaccessible to other physical devices; use a private routed network or a suitably restricted bridged network if authorized endpoints need to reach the manager.

Follow [VM creation and lab topology](docs/operations.md) for a fresh Ubuntu installation. Use a dedicated user, an IP address that stays stable (e.g., DHCP reservation), enable SSH, and update Ubuntu. Use the detailed [network and Wazuh server guide](docs/wazuh-setup.md) for commands, firewall connectivity, installation, and indexer account creation.

### B. Install Wazuh and enroll your endpoints

Follow the version-specific [Wazuh 4.14 quickstart](https://documentation.wazuh.com/4.14/quickstart.html) on the Ubuntu server. Do not use the latest major release blindly: this app queries Wazuh 4.x's `wazuh-alerts-*` index structure and has not been validated against Wazuh 5.x.

The manager's dashboard gives you platform-specific commands to install and enroll an agent on each Windows or Linux system you wish to monitor. Agents send alerts through the manager to the indexer; SentinelAI does not need an agent on the analyst's machine unless you also want to monitor it. Use your own manager IP, not the original author's IP. See [Endpoint onboarding](docs/endpoint-onboarding.md).

Create a dedicated read-only indexer user, restricted to the alerts index. Obtain your own Wazuh root CA, not the admin private key. Instructions: [Wazuh server guide](docs/wazuh-setup.md).

### C. Install NetAlertX

Install Docker Engine and the Compose plugin on Linux using the [Docker Ubuntu installation guide](https://docs.docker.com/engine/install/ubuntu/). Test Docker with `sudo docker run --rm hello-world`.

Use the vendor Compose baseline or the included `infrastructure/netalertx-compose.yml` lab template. Then follow [NetAlertX setup](docs/netalertx-setup.md) to launch it, set an authorized subnet/interface, generate your API token and confirm that the API on port 20212 returns the expected devices array.

### D. Connect services using SSH tunnels

This example runs SentinelAI on an analyst workstation and Wazuh/NetAlertX on one Ubuntu server. Replace the example account and address with your own. From the analyst workstation open a terminal:

```bash
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:9200:127.0.0.1:9200 -L 127.0.0.1:20212:127.0.0.1:20212 socadmin@xxx.xxx.x.xx
```

Keep it running. It forwards the local ports to services on the server without publishing the indexer or API on the Internet. If services are on different servers, create separate tunnels to each. If SentinelAI is installed on the same Linux server as both services, loopback URLs work directly and tunnels are unnecessary. The original lab used two independent tunnels.

The Wazuh HTTPS endpoint must have a certificate matching the host name or IP in your URL. If the example loopback URL does not match your certificate, see [TLS troubleshooting](docs/wazuh-setup.md); do not disable TLS verification.

### E. Configure your local SentinelAI application

Use the dependency installation steps from section 1, but do not start demo mode. Copy your own public root CA certificate into the repository root as `wazuh-root-ca.pem` or configure an alternate path. Keep it out of Git.

Windows:

```powershell
Copy-Item .env.example .env
notepad .env
```

Linux / macOS:

```bash
cp .env.example .env
chmod 600 .env
nano .env
```

Fill in the settings:

| Key | What to enter |
| --- | --- |
| SENTINELAI_MODE | live |
| WAZUH_URL | https://127.0.0.1:9200 (if certificate matches loopback) |
| WAZUH_USERNAME | Your dedicated indexer read-only account |
| WAZUH_PASSWORD | Its password |
| WAZUH_CA_PATH | Your CA file path, relative to project or absolute |
| NETALERTX_URL | http://127.0.0.1:20212 via tunnel or local Linux service |
| NETALERTX_TOKEN | Your own NetAlertX API token |
| GEMINI_API_KEY | Your key from [Google AI Studio](https://aistudio.google.com/app/apikey) |
| GEMINI_SHARE_DEFENDER_NAMES | false by default; opt in only after reviewing the data protection implications |
| GEMINI_MODEL | gemini-3.1-flash-lite, the original lab model, or a supported model for your key |

Quote values containing spaces, # or other dotenv-special characters and do not post your secrets in issues or screenshots. Gemini is a cloud API: live report generation requires internet access and a valid model/key/quota. Review [Gemini API key documentation](https://ai.google.dev/gemini-api/docs/api-key) and your organization's data-handling requirements. No provider account or key is included.

### F. Start SentinelAI live

Windows:

```powershell
.\.venv\Scripts\python.exe main.py
```

Linux/macOS:

```bash
.venv/bin/python main.py
```

Or run `python -m uvicorn main:app --host 127.0.0.1 --port 8010` inside the activated environment. Keep the SSH tunnel running.

Open [the local dashboard](http://127.0.0.1:8010/dashboard). The connection badge should show both sources connected. Select level 5+ to focus on matching higher-level records, then generate an AI report deliberately. Data fetching does not automatically call Gemini. Never bind to 0.0.0.0 or publish this unauthenticated lab interface on the Internet.

## 3. Connect additional endpoints

1. Ensure the endpoint can reach the Wazuh manager via authorized private network/VPN routes.
2. Deploy and enroll its supported Wazuh agent via the manager's UI; use a unique name.
3. Confirm agent status is Active.
4. Generate benign activity (e.g., a normal login) and confirm its alert in Wazuh Threat Hunting.
5. Refresh SentinelAI: matching alerts appear automatically with their endpoint names.
6. NetAlertX inventory is separate. A new device must be visible to its configured scanner; adding a Wazuh agent does not automatically extend the scanned subnet.

No Python changes are required for additional endpoints using the same manager. This version uses **one Wazuh indexer URL and one NetAlertX API URL**. Multiple independent managers require separate configurations/instances or a future multi-source design.

For Windows Defender event-channel collection and end-to-end EICAR validation, follow [Defender setup](docs/defender-validation.md). For routers, switches, IoT, other networks and restart instructions, see [lab topology and operations](docs/operations.md).

## 4. Optional Grafana dashboard

Grafana is complementary to the built-in SentinelAI dashboard. Follow the [Grafana reconstruction guide](docs/grafana-setup.md) to create the original panels using OpenSearch and Infinity plugins. No proprietary export or credentials are included. Grafana is not required to run the app.

## 5. Verify the complete installation

1. Open http://127.0.0.1:8010/docs (Swagger) and test GET /alerts, GET /devices.
2. Test GET /analysis-preview before any AI request. Review the aggregated payload; no raw logs, full file paths, usernames, IPs or device names should be present. Known EICAR information and allowlisted filenames may appear.
3. Follow the [controlled validation cases](docs/validation.md).
4. In live mode, click Generate AI report and verify the date, level labels, sample counts, rule mappings and human-review warning.
5. Click Download report (.md). Review results against Wazuh, not just the model's verdict.

Run the included offline tests with `python -m pip install -r requirements-dev.txt` then `python -m unittest discover -s tests -v` from the project root using the venv Python. These tests do not need external services or an API key.

## API

| Method | Endpoint | Description |
| --- | --- | --- |
| GET | / | App version/status, operating mode |
| GET | /dashboard | Local analyst interface |
| GET | /alerts?limit=100&min_level=3 | Up to 100 latest matching Wazuh alerts within 24 hours |
| GET | /devices | NetAlertX records returned by its API |
| GET | /analysis-preview?min_level=5 | Exact sanitized payload without calling AI |
| POST | /analyze?min_level=5 | Live Gemini report or offline demo report |
| GET | /docs | Interactive API documentation |

## Validated capabilities

| Test in original lab | Evidence |
| --- | --- |
| Windows/Linux alert ingestion | Live Wazuh alerts for both endpoints |
| Authentication failures | Native rules 5503, 5401 and 5760, level 5 |
| Repeated SSH failures | Synthetic logtest only: rule 5763, level 10 |
| Historical OpenSSH signature | Synthetic logtest only: rule 5707, level 14 |
| Safe EICAR test | Live Defender 1116 → Wazuh 62123 level 12 → dashboard → AI report |
| Network asset discovery | NetAlertX inventory including virtual devices and gateway |

The project has not validated a live critical event, an actual compromise or a detection accuracy percentage. High severity is not proof of an attack.

## Security, privacy & limitations

- Read-only indexer access; no automated endpoint isolation, user blocking or destructive response operations.
- Gemini receives bounded numeric rule IDs/levels, allowlisted descriptions, aggregate counts, verified static MITRE mappings and minimized Defender evidence (event 1116, endpoint aliases, known EICAR signature, allowlisted basenames and selected severity/source fields). Full paths and original hostnames stay local. Setting GEMINI_SHARE_DEFENDER_NAMES=true also enables constrained non-test threat names and file/process basenames, which may contain sensitive information; leave it false by default. This is a lab design, not a compliance certification or foolproof sanitization guarantee.
- The NetAlertX token may have broader service permissions: protect it like a password. Never expose it to the browser. Keep the local API behind the tunnel or local connection.
- Live AI samples up to 50 newest alerts. Dashboard panels sample up to 100. Neither is a complete daily count. Device counts are returned API records, not a count of all physical assets; some releases may paginate results.
- Unknown Wazuh rule IDs are labeled unmapped in AI data. This is a description allowlist limitation, not evidence of a broken Wazuh decoder. MITRE mappings do not confirm attacker intent. Do not use model-generated conclusions without validation.
- This app is for one local analyst in a trusted lab. It has no user authentication, multi-tenancy, production rate limiting, durable case tracking or automatic response system. Do not expose it publicly.
- Model output can be inaccurate, incomplete or truncated. The final judgment remains with the analyst. Information is sent to a cloud model only on explicit analysis in live mode; check provider data policies before using real-world security telemetry.
- Wazuh 4.14 is the compatibility baseline. The original NetAlertX installation used the latest tag; its exact image digest and original Python dependency versions were not captured. The compose file permits an image override; test a compatible image and record its digest. Package dependencies use version ranges, not an exact original lockfile. Future major releases may need adapters.
- No live external systems were provisioned during packaging. The original lab was validated independently; this release merges its alert-enrichment update with demo, packaging and configuration features tested locally with fixtures/mocks. Actual clean live deployments still require verification.

## Troubleshooting

See [troubleshooting](docs/troubleshooting.md) for unavailable data sources, TLS, agents, Docker, Gemini quota and ports.

## Repository contents

- main.py, dashboard.html — local API and analyst UI
- .env.example, requirements.txt, requirements-dev.txt, .gitignore — configuration and dependencies
- demo/ — synthetic fixture data (not copied from the original network)
- infrastructure/ — NetAlertX Compose template
- scripts/ — local setup helpers
- docs/ — server, onboarding, network discovery, Grafana, validation and troubleshooting guides
- tests/ — repeatable offline tests

## Credits & license

Project: SentinelAI, Nithish Yendluri. Wazuh, NetAlertX, Grafana, Google Gemini, Docker and the Python packages are independent third-party projects; their trademarks and licenses remain their own. This repository is not affiliated with those organizations. The original project code in this package is offered under MIT (see LICENSE).

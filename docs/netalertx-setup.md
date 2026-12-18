# NetAlertX network inventory

Install Docker Engine and the Compose plugin on your Ubuntu SOC server using [Docker's official instructions](https://docs.docker.com/engine/install/ubuntu/). Review the [NetAlertX Docker guide](https://docs.netalertx.com/DOCKER_INSTALLATION/) and [API guide](https://docs.netalertx.com/API_DEVICE/).

## Start the service

**Recommended for a fresh install:** follow the [official Compose baseline](https://docs.netalertx.com/DOCKER_COMPOSE/), download the baseline compose file linked there, and run it in its own directory with `sudo docker compose up -d`. Set the documented LISTEN_ADDR=127.0.0.1 where supported, use host networking for local discovery, and verify the UI/API ports. Use the included template below as an alternative; do not start both.

### Alternative included template

Copy or clone the repository to the Ubuntu server. From its infrastructure directory:

```bash
mkdir -p netalertx-data
sudo chown 20211:20211 netalertx-data
sudo docker compose -f netalertx-compose.yml up -d
sudo docker compose -f netalertx-compose.yml ps
sudo docker logs --tail 50 netalertx
```

The template uses a Linux host network, the scanner's required network capabilities, persistent data, and ports 20211 (UI) / 20212 (API). It is adapted from the vendor's Docker instructions, not a recovered copy of the original lab Compose file. If the vendor changes its permission/mount requirements, use its documented Compose example and confirm the same API response fields. Do not use privileged/root containers as a blanket permissions fix; use the documented ownership and required capabilities.

Only expose UI/API to a trusted local network or SSH tunnels. Prefer also forwarding 20211 to the analyst workstation rather than making the UI public. If necessary create a separate SSH forward:
```bash
ssh -N -L 127.0.0.1:20211:127.0.0.1:20211 socadmin@192.168.1.50
```

## Configure scanning

1. Open the local forwarded UI http://127.0.0.1:20211 (or its authorized private URL).
2. On the server run `ip -br addr` and `ip route` to identify the reachable subnet and actual NIC.
3. In NetAlertX settings, configure SCAN_SUBNETS (ARPSCAN enabled). An example entry is `192.168.1.0/24 --interface=ens33`; replace both with your authorized range and NIC.
4. Save and wait for a scan. Inventory can include the gateway, virtual adapter, and device records. A NAT VM normally sees only its virtual segment, not all devices on the physical LAN.
5. Configure a unique API_TOKEN in Settings. Secure the UI and token. Use that token in the local SentinelAI .env. Send it only to the trusted local API/tunnel.

## API verification

With the README's 20212 tunnel running, use a local terminal. Enter the token without exposing it in command history. In PowerShell (the value entered is masked):

```powershell
$secure = Read-Host "NetAlertX API token" -AsSecureString
$token = [System.Net.NetworkCredential]::new("", $secure).Password
Invoke-RestMethod -Uri "http://127.0.0.1:20212/devices" -Headers @{Authorization="Bearer $token"}
Remove-Variable token,secure
```

The compatible response has a top-level devices array and each record may contain devName, devLastIP, devType, devVendor, devPresentLastScan (1 online, 0 offline). Do not assume other API versions return the same schema; inspect the API docs on your server. Some releases paginate results.

## Record the image version

The original lab used the latest tag; its digest is unknown. Record the image used in your deployment:

```bash
sudo docker image inspect ghcr.io/netalertx/netalertx:latest --format '{{json .RepoDigests}}'
```

For reproducibility, replace the image setting in the Compose file with the tested tag or digest. Do not reset persistent data just to upgrade. Back up your own config/data and follow vendor upgrade notes.

# Lab topology, startup and expansion

## Choosing where everything runs

For a 16 GB Windows laptop, run the SOC infrastructure in one Ubuntu Server 24.04 VM and run Python/Grafana on the Windows host. This is a small training lab, not sizing for production. More monitored systems, retained logs and concurrent services need more resources.

1. Download the Ubuntu Server 24.04 LTS ISO from https://ubuntu.com/download/server and install VMware Workstation or another supported hypervisor.
2. Create a new Linux Ubuntu 64-bit VM, attach the ISO, allocate approximately 4 vCPU, 8 GB RAM and an 80 GB virtual disk. Reserve enough RAM for the host. Use NAT initially.
3. Boot the ISO, install Ubuntu Server in the VM's virtual disk, choose a unique hostname (for example soc-server), a local admin account, enable OpenSSH Server during setup, and reboot/remove the ISO when instructed.
4. Log in from the VM console and run `ip -br addr`. Record the actual assigned private address. Follow the Wazuh server guide; do not copy someone else's IP.
5. Use the Windows host as an enrolled test endpoint, or add other Windows/Linux VMs. Keep network access scoped to your own authorized lab.

| Source | What must be configured |
| --- | --- |
| Windows PCs or VMs | Wazuh agent, unique enrollment, Windows event channels as required |
| Linux servers or VMs | Wazuh agent (not on manager itself), relevant log inputs |
| Routers, switches, printers, IoT | NetAlertX on their reachable authorized scan segment; inventory only |
| Additional subnet/physical LAN | Approve scan scope, provide appropriate network visibility, configure scanner; routed networks may need a scanner on each L2 segment |
| Firewalls, DNS, web servers, IDS | Separate supported log ingestion/decoders and validation; not implemented out of the box |
| Cloud and identity services | Additional integrations and authentication; not implemented in this version |

VMware NAT typically discovers its own virtual segment. It does not grant access to all physical LAN assets. To scan your own physical LAN, place the Ubuntu scanner in that segment (e.g. restricted bridged network), or deploy it to another authorized Linux host. Configure firewall rules to protect the management ports. Do not expose services publicly or scan arbitrary third-party ranges. Inventory does not mean traffic inspection, vulnerability detection, or authorization.

## After a host or guest restart

1. Power on Ubuntu VM, allow services to start, then log into its console or via SSH.
2. On Ubuntu:
   ```bash
   sudo systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard filebeat docker
   sudo docker ps -a
   sudo docker start netalertx
   sudo ss -lntp
   ```
   Start any inactive expected service with `sudo systemctl start SERVICE` (substitute the actual name). If NetAlertX is already running, skip docker start. Check logs for failures.
3. On analyst workstation, open a **local** terminal (Windows prompt starts PS C:\, not socadmin@soc-server) and re-establish SSH forwarding from README. Keep that terminal open. If already connected to Ubuntu, use a separate local terminal.
4. Start SentinelAI in a separate local terminal from repository folder. Refresh the dashboard. Restart optional Grafana if needed.
5. Confirm both sources connected and the agent state remains Active. No reinstall or regeneration of API keys is normally required.

For an unexpected reboot: use `uptime`, `last -x`, `sudo journalctl -b -1 -e` and `sudo journalctl -k -b -1` on Ubuntu to investigate. An orderly reboot log does not identify the initiator by itself. Do not disable security updates or mask reboot controls as a routine setup step.

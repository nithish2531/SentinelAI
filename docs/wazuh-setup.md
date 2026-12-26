# Ubuntu networking, SSH, Wazuh 4.14 and indexer access

This guide assumes a dedicated lab VM/server you administer. If Wazuh is already installed, do not reinstall it; continue with the reader account and connection checks. The original setup used Ubuntu 24.04, 4 vCPU, 8 GB RAM and a VMware NAT network.

## 1. Network and SSH

On the Ubuntu server console:

```bash
ip -br addr
ip route
sudo apt update
sudo apt upgrade
sudo apt install openssh-server curl ca-certificates
sudo systemctl enable --now ssh
```

If upgrades require a reboot, reboot from the VM console when appropriate. Set your own time zone if desired (the original lab used Asia/Kolkata). Check time synchronization with `timedatectl`.

Keep a stable address using a DHCP reservation or an unused static IP outside the DHCP pool with the correct prefix, gateway, and DNS. Do not copy the original lab IP or assume the interface is ens33. If editing Netplan, back up the existing configuration, use the VM console and test with `sudo netplan try` before confirming. Never change networking over the only SSH session without console access.

From the analyst machine, use your actual IP and account:

```powershell
Test-NetConnection 192.168.1.50 -Port 22
ssh socadmin@192.168.1.50
```

Verify the SSH host key fingerprint through a trusted console before accepting it (check `sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`). For endpoints outside NAT, arrange an authorized private routing or VPN path; do not forward agent ports through a public router just for the lab.

## 2. Install Wazuh 4.14 all-in-one

Read the [version-specific quickstart](https://documentation.wazuh.com/4.14/quickstart.html) before running the vendor installer. Review the package source and version, then on the Ubuntu VM:

```bash
curl -fLO https://packages.wazuh.com/4.14/wazuh-install.sh
sudo bash ./wazuh-install.sh -a
```

The installer creates credentials; store them securely. Open the manager dashboard at https://YOUR_SERVER_ADDRESS and verify the certificate against your installation CA before trusting it.

```bash
sudo systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard filebeat
sudo ss -lntp
```

Each service should report active. Do not publish the installation archive: it contains credentials and key material.

Allow only the required services from trusted private peers (restrict sources in the appropriate VM/cloud/firewall settings): SSH TCP 22 from the analyst, dashboard TCP 443 from the analyst, agent events TCP 1514 and enrollment TCP 1515 from authorized endpoints in this 4.14 deployment. Keep indexer TCP 9200 and NetAlertX API 20212 private; loopback SSH forwards are preferred. Review firewall rules from the VM console before enabling or changing them to prevent lockout.

## 3. Create indexer credentials

In the Wazuh dashboard's Indexer management / Security UI (labels vary with version):

1. In Roles, create a role named sentinelai_readonly.
2. Add the read-only cluster action group cluster_monitor, and an index permission for wazuh-alerts-* with the read action group. For Grafana multi-search, if necessary add the read-only cluster_composite_ops_ro group if available in your release; avoid write/administrative permissions.
3. In Internal users create a unique user sentinelai_reader with a strong password.
4. Map this user to sentinelai_readonly. Do not add administrative or all-access roles.
5. Use these credentials in SentinelAI and optionally in Grafana. This is an **indexer** account, not the separate Wazuh manager API on port 55000.

Reference: [Wazuh indexer user/role documentation](https://wazuh.github.io/wazuh-indexer-plugins/ref/security/defining-users-and-roles.html). If a read request is denied, inspect the denied action and add only the required read permission rather than giving full access.

## 4. Transfer the public CA certificate

On the server, confirm the CA used to sign its indexer certificate. In the original Wazuh installation it was:

```bash
sudo ls -l /etc/wazuh-indexer/certs/root-ca.pem
sudo install -m 644 -o "$(id -un)" /etc/wazuh-indexer/certs/root-ca.pem "$HOME/wazuh-root-ca.pem"
```

On the analyst workstation, in the SentinelAI folder (substitute your server user and IP):

```bash
scp socadmin@192.168.1.50:~/wazuh-root-ca.pem .
```

This is the public CA certificate, not a server private key or admin signing key. Verify its fingerprint with the server. Remove the temporary home-directory copy if desired. Set WAZUH_CA_PATH in .env to this file. Python will enforce CA and hostname validation.

## 5. Establish and verify indexer access

Start the SSH tunnel described in README, then on Windows:

```powershell
Test-NetConnection 127.0.0.1 -Port 9200
curl.exe --cacert .\wazuh-root-ca.pem -u sentinelai_reader "https://127.0.0.1:9200/wazuh-alerts-*/_search?size=0"
```

Curl prompts for the password instead of putting it in shell history. Linux/macOS: use curl and ./wazuh-root-ca.pem. Expect search JSON with hits, not Unauthorized. A fresh installation may not have an alerts index until the first alerts are produced.

### TLS troubleshooting

If the HTTPS certificate is not valid for 127.0.0.1, inspect its subject alternative names from the server's certificate files, e.g. `openssl x509 -in /path/to/indexer-cert.pem -noout -ext subjectAltName`. If it contains a DNS name, use that name in WAZUH_URL and resolve it to your local tunnel address on the analyst machine (only if this does not conflict with other services), or use a private HTTPS route to the actual certified name with restrictive access controls. If the certificate has only an IP SAN for the server address, use that exact private IP over an approved direct route with a restricted indexer listener/firewall, or have the system administrator issue a correctly matched certificate following the vendor guide. Do not set verify=False, curl -k, or disable TLS validation. Do not change listeners unless necessary, and restrict them to trusted networks.

For agent onboarding, continue to [endpoint-onboarding.md](endpoint-onboarding.md).

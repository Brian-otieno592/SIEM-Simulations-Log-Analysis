# SIEM Lab Setup Guide

**OS:** Ubuntu 20.04 / 22.04 / 24.04 LTS (or any Debian-based distro)  
**Style:** CLI-first — no GUI required  
**Time to complete:** ~20 minutes

---

## Overview

This guide sets up a full CLI-based threat detection lab:

| Step | Script | Installs |
|------|--------|---------|
| 1 | `01-suricata-install.sh` | Suricata IDS/IPS + ET Open rules |
| 2 | `02-tshark-tools-install.sh` | TShark, tcpdump, nmap, ngrep, jq |
| 3 | `03-zeek-install.sh` | Zeek network analysis framework |
| 4 | `04-environment-verify.sh` | Verify everything works |

---

## Prerequisites

```bash
# Minimum specs
# RAM:  2 GB (4 GB recommended)
# Disk: 10 GB free
# OS:   Ubuntu 20.04+ (fresh install or VM)

# Check your OS version
lsb_release -a

# Update system before starting
sudo apt-get update && sudo apt-get upgrade -y
```

---

## Step 1: Clone the Repo

```bash
git clone https://github.com/Brian-otieno592/SIEM-Simulations-Log-Analysis.git
cd SIEM-Simulations-Log-Analysis
chmod +x setup/*.sh
```

---

## Step 2: Install Suricata

```bash
sudo ./setup/01-suricata-install.sh
```

**What it does:**
- Installs Suricata from the official OISF PPA (always gets the latest stable)
- Downloads and enables the Emerging Threats Open ruleset (~40,000 rules)
- Copies `rules/local.rules` for custom detections
- Configures eve.json unified log output
- Enables and starts the systemd service

**Verify:**
```bash
sudo systemctl status suricata
sudo tail -f /var/log/suricata/eve.json | jq .
```

---

## Step 3: Install TShark and CLI Packet Tools

```bash
sudo ./setup/02-tshark-tools-install.sh
```

**Installs:** tshark, tcpdump, nmap, ngrep, p0f, jq, dnsutils, net-tools

**Verify:**
```bash
tshark --version
tcpdump --version
nmap --version
```

> After install, log out and back in so your user is in the `wireshark` group
> (allows TShark to capture without sudo).

---

## Step 4: Install Zeek (Optional but Recommended)

```bash
sudo ./setup/03-zeek-install.sh
```

Zeek produces structured, human-readable log files from live traffic or pcap files.
Logs include: `conn.log`, `dns.log`, `http.log`, `ssl.log`, `files.log`, `notice.log`.

**Verify:**
```bash
zeek --version
```

---

## Step 5: Verify Everything

```bash
./setup/04-environment-verify.sh
```

Expected output: all tools green (✓). If anything fails, the script tells you which tool
to investigate.

---

## First Detection Test

```bash
# 1. Download a test pcap (Suricata test file)
wget https://www.malware-traffic-analysis.net/2024/01/01/2024-01-01-traffic-analysis-exercise.pcap.zip
unzip *.zip && rm *.zip
# password for most MTA pcaps: infected

# 2. Run Suricata against it
mkdir -p /tmp/test-run
sudo suricata -r *.pcap -c /etc/suricata/suricata.yaml -l /tmp/test-run/ --runmode single

# 3. Read alerts
cat /tmp/test-run/eve.json | jq 'select(.event_type=="alert")' | jq '{
    timestamp,
    alert: .alert.signature,
    severity: .alert.severity,
    src: .src_ip,
    dst: .dest_ip,
    port: .dest_port
}'
```

---

## Daily Usage Commands

```bash
# Monitor live alerts
sudo tail -f /var/log/suricata/eve.json | jq 'select(.event_type=="alert")'

# Top alert signatures today
cat /var/log/suricata/eve.json | jq -r 'select(.event_type=="alert") | .alert.signature' | sort | uniq -c | sort -rn | head 20

# Alert severity breakdown
cat /var/log/suricata/eve.json | jq 'select(.event_type=="alert") | .alert.severity' | sort | uniq -c

# All unique source IPs generating alerts
cat /var/log/suricata/eve.json | jq -r 'select(.event_type=="alert") | .src_ip' | sort -u

# Update rules
sudo suricata-update
sudo systemctl reload suricata

# TShark — capture to file (10,000 packets)
sudo tshark -i eth0 -c 10000 -w /tmp/capture.pcap

# TShark — read and filter
tshark -r /tmp/capture.pcap -Y 'http.request.method == "POST"' -T fields     -e ip.src -e http.host -e http.request.uri

# Zeek — analyse a pcap
cd /tmp && mkdir zeek-out && cd zeek-out
zeek -r /tmp/capture.pcap
ls -la          # conn.log, dns.log, http.log, ssl.log, ...
cat dns.log | zeek-cut query answers | grep -v "^-" | head 20
```

---

## Troubleshooting

| Problem | Fix |
|---------|-----|
| Suricata not starting | `journalctl -u suricata -n 50` |
| No alerts in eve.json | Check `suricata -T -c /etc/suricata/suricata.yaml` for config errors |
| TShark permission denied | `sudo usermod -aG wireshark $USER && newgrp wireshark` |
| Zeek not in PATH | `export PATH=/opt/zeek/bin:$PATH` or add to `~/.bashrc` |
| Rules not loading | `sudo suricata-update && sudo systemctl reload suricata` |

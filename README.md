# SIEM Simulations & Log Analysis 🔍

**Owner:** Brian Otieno  
**Focus:** Threat detection using open-source SIEM tools — Suricata, TShark, tcpdump, Zeek

> This repository documents a home/cloud lab for practising real intrusion detection,
> custom rule writing, log parsing, and incident analysis using CLI-first open-source tools.

---

## 🗂️ Repository Structure

```
SIEM-Simulations-Log-Analysis/
├── setup/
│   ├── 01-suricata-install.sh       ← Suricata IDS/IPS install + config
│   ├── 02-tshark-tools-install.sh   ← TShark, Editcap, Mergecap (Wireshark CLI)
│   ├── 03-zeek-install.sh           ← Zeek network analysis framework
│   ├── 04-environment-verify.sh     ← Verify everything installed correctly
│   └── SETUP-GUIDE.md               ← Step-by-step setup walkthrough
├── rules/
│   ├── local.rules                  ← Custom Suricata detection rules
│   └── rules-explained.md           ← What each rule does and why
├── labs/
│   ├── lab-01-suricata-basics.md    ← First detection, reading eve.json
│   ├── lab-02-tshark-analysis.md    ← Packet analysis workflows
│   └── lab-03-log-correlation.md    ← Correlating Suricata + system logs
├── logs/                            ← Sample log outputs for reference
│   └── sample-eve.json              ← Sample Suricata eve.json output
└── README.md
```

---

## 🛠️ Tools Covered

| Tool | Type | Purpose |
|------|------|---------|
| **Suricata** | IDS/IPS | Network threat detection, custom rules, pcap analysis |
| **TShark** | Packet analysis | CLI Wireshark — capture, filter, dissect |
| **tcpdump** | Packet capture | Lightweight capture, BPF filtering |
| **Zeek** | Network framework | Protocol analysis, connection logs, scripting |
| **jq** | JSON processor | Parse Suricata's eve.json output |
| **Python 3** | Scripting | Log parsing automation |

---

## 🚀 Quick Start

```bash
# 1. Clone this repo
git clone https://github.com/Brian-otieno592/SIEM-Simulations-Log-Analysis.git
cd SIEM-Simulations-Log-Analysis

# 2. Run the full setup (Ubuntu 22.04+ / Debian-based)
chmod +x setup/*.sh
sudo ./setup/01-suricata-install.sh
sudo ./setup/02-tshark-tools-install.sh
sudo ./setup/03-zeek-install.sh
./setup/04-environment-verify.sh

# 3. Test Suricata against a pcap
sudo suricata -r logs/sample.pcap -c /etc/suricata/suricata.yaml -l /tmp/suricata-test/
cat /tmp/suricata-test/eve.json | jq '.alert | select(.severity == 1)'
```

---

## 📡 Detection Coverage

| Threat Category | Detection Method | Rule Source |
|----------------|-----------------|-------------|
| Port scanning | Suricata — SYN sweep detection | `rules/local.rules` |
| SSH brute force | Suricata — connection threshold | `rules/local.rules` |
| DNS exfiltration | Suricata — long DNS queries | `rules/local.rules` |
| HTTP cleartext creds | Suricata — POST body patterns | `rules/local.rules` |
| ICMP flood | Suricata — rate threshold | `rules/local.rules` |
| Emerging threats | ET Open ruleset | Auto-updated via suricata-update |

---

## 🔗 Related Repositories

| Repository | Purpose |
|------------|---------|
| [confidential-computing](https://github.com/Brian-otieno592/confidential-computing) | Projects and lab work hub |
| [google-cybersecurity-certificate](https://github.com/Brian-otieno592/google-cybersecurity-certificate) | Course notes — Course 6 covers detection theory |
| [google-cybersecurity-portfolio](https://github.com/Brian-otieno592/google-cybersecurity-portfolio) | Portfolio deliverables |

# Lab 01: Suricata Basics — Your First Detection

**Prerequisite:** Suricata installed (`./setup/01-suricata-install.sh` complete)  
**Time:** 30-45 minutes

---

## Objective

By the end of this lab you will:
- Run Suricata against a pcap file
- Read and parse alerts from `eve.json`
- Understand the alert structure
- Run your first custom rule

---

## Part 1: Run Suricata Against a Sample Pcap

```bash
# Create an output directory
mkdir -p /tmp/lab01

# Run Suricata against the sample eve.json (or any pcap you have)
# If you have a real pcap:
# sudo suricata -r /path/to/capture.pcap -c /etc/suricata/suricata.yaml -l /tmp/lab01/

# For this lab, we'll use the sample log in this repo:
cp logs/sample-eve.json /tmp/lab01/eve.json
```

---

## Part 2: Read Alerts with jq

```bash
# All events
cat /tmp/lab01/eve.json | jq .

# Alerts only
cat /tmp/lab01/eve.json | jq 'select(.event_type=="alert")'

# Clean alert summary
cat /tmp/lab01/eve.json | jq -r 'select(.event_type=="alert") | 
    "[\(.alert.severity)] \(.timestamp) \(.src_ip):\(.src_port) -> \(.dest_ip):\(.dest_port) | \(.alert.signature)"'

# Count alerts by signature
cat /tmp/lab01/eve.json | jq -r 'select(.event_type=="alert") | .alert.signature'     | sort | uniq -c | sort -rn

# Severity 1 (critical) alerts only
cat /tmp/lab01/eve.json | jq 'select(.event_type=="alert" and .alert.severity==1)'

# DNS events
cat /tmp/lab01/eve.json | jq 'select(.event_type=="dns")'

# HTTP events with URL
cat /tmp/lab01/eve.json | jq -r 'select(.event_type=="http") | "\(.src_ip) -> \(.http.hostname)\(.http.url)"'
```

---

## Part 3: What the Fields Mean

| Field | Meaning |
|-------|---------|
| `event_type` | Type: `alert`, `dns`, `http`, `tls`, `flow`, `stats` |
| `src_ip` / `dest_ip` | Source and destination IP addresses |
| `src_port` / `dest_port` | Ports |
| `proto` | Protocol (TCP, UDP, ICMP) |
| `alert.signature` | Rule that fired — human readable |
| `alert.signature_id` | Rule SID — unique identifier |
| `alert.severity` | 1=Critical, 2=Major, 3=Minor |
| `alert.category` | Attack category (Recon, Web Attack, etc.) |
| `app_proto` | Detected application protocol (http, ssh, tls, dns) |

---

## Part 4: Identify the Incidents in the Sample Log

Look at `logs/sample-eve.json` and answer:

1. What is the source IP conducting SSH brute force?
2. What suspicious DNS query was made — to what domain?
3. What internal host connected to port 4444 externally?
4. What SQL injection payload was used — and against which URL?

**Check your answers** against the `rules/rules-explained.md` file.

---

## Part 5: Write Your Own Rule

Create a rule that detects HTTP requests with `admin` in the URI:

```bash
sudo nano /etc/suricata/rules/local.rules
```

Add this rule:
```
alert http any any -> $HTTP_SERVERS any (
    msg:"HTTP request targeting admin path";
    flow:to_server,established;
    http.uri;
    content:"/admin";
    nocase;
    classtype:web-application-activity;
    sid:9000001;
    rev:1;
)
```

**Test it:**
```bash
# Reload rules without restarting (Suricata 6+)
sudo suricata-update
sudo kill -USR2 $(cat /var/run/suricata.pid)

# Or restart:
sudo systemctl reload suricata

# Trigger the rule (from a different terminal):
curl http://localhost/admin 2>/dev/null

# Check for alert:
sudo tail -20 /var/log/suricata/eve.json | jq 'select(.event_type=="alert")'
```

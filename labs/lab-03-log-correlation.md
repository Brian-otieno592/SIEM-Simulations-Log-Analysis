# Lab 03: Log Correlation — Building a Full Incident Timeline

**Prerequisites:** Labs 01 and 02 complete; Suricata running  
**Time:** 60-90 minutes

---

## Objective

Correlate evidence from multiple log sources to reconstruct an incident timeline:
- Suricata `eve.json` — network-layer alerts
- Linux `auth.log` — authentication events
- Web server `access.log` — application layer

By the end: one unified timeline showing what happened, when, and from where.

---

## Why Correlation Matters

A single log source gives you one perspective. An attacker may:
- Appear in Suricata as a port scan (network layer)
- Appear in auth.log as failed SSH logins (OS layer)
- Appear in access.log probing web endpoints (application layer)

Only by correlating all three do you see the full attack chain.

---

## Setup

```bash
SURICATA_LOG="/var/log/suricata/eve.json"
AUTH_LOG="/var/log/auth.log"             # Debian/Ubuntu
# AUTH_LOG="/var/log/secure"             # RHEL/CentOS
WEB_LOG="/var/log/nginx/access.log"      # Nginx
# WEB_LOG="/var/log/apache2/access.log"  # Apache

# If you don't have an active web server, use the sample log in this repo:
# cp logs/sample-eve.json /tmp/eve.json && SURICATA_LOG="/tmp/eve.json"
```

---

## Part 1: Extract Attacking IPs from Suricata

```bash
# All source IPs generating alerts — sorted by count
cat $SURICATA_LOG | jq -r 'select(.event_type=="alert") | .src_ip' \
    | sort | uniq -c | sort -rn | head 20

# Save top attacking IPs for correlation
cat $SURICATA_LOG | jq -r 'select(.event_type=="alert") | .src_ip' \
    | sort | uniq -c | sort -rn | head 10 | awk '{print $2}' > /tmp/suspect_ips.txt

echo "Suspect IPs:"
cat /tmp/suspect_ips.txt

# Alert detail for each suspect IP
while IFS= read -r ip; do
    echo "=== $ip ==="
    cat $SURICATA_LOG | jq -r \
        --arg ip "$ip" \
        'select(.event_type=="alert" and .src_ip==$ip) | "\(.timestamp[:19]) \(.alert.signature)"' \
        | tail -5
done < /tmp/suspect_ips.txt
```

---

## Part 2: Cross-Reference Against Auth Logs

```bash
# Check if any suspect IP tried to authenticate
while IFS= read -r ip; do
    count=$(grep "$ip" $AUTH_LOG 2>/dev/null | wc -l)
    if [[ $count -gt 0 ]]; then
        echo "AUTH HIT: $ip ($count events)"
        grep "$ip" $AUTH_LOG | tail -5
        echo ""
    fi
done < /tmp/suspect_ips.txt

# Successful logins from suspect IPs (highest priority finding)
while IFS= read -r ip; do
    if grep -q "Accepted" $AUTH_LOG 2>/dev/null && grep "Accepted" $AUTH_LOG | grep -q "$ip"; then
        echo "SUCCESSFUL LOGIN FROM SUSPECT IP: $ip"
        grep "Accepted" $AUTH_LOG | grep "$ip"
    fi
done < /tmp/suspect_ips.txt

# Total failed login stats across all IPs
grep "Failed password" $AUTH_LOG 2>/dev/null | \
    awk '{print $(NF-3)}' | sort | uniq -c | sort -rn | head 20
```

---

## Part 3: Cross-Reference Against Web Logs

```bash
# Web requests from suspect IPs
while IFS= read -r ip; do
    count=$(grep "^$ip " $WEB_LOG 2>/dev/null | wc -l)
    if [[ $count -gt 0 ]]; then
        echo "WEB HIT: $ip ($count requests)"
        grep "^$ip " $WEB_LOG | awk '{print $7, $9}' | sort | uniq -c | sort -rn | head 10
        echo ""
    fi
done < /tmp/suspect_ips.txt

# Suspicious web patterns from any IP
grep -Ei "union.{0,20}select|'--|drop table|\.\./|<script|%3cscript" $WEB_LOG 2>/dev/null | \
    awk '{print $1, $7, $9}' | head 20

# Automated scanner user agents
grep -Ei "sqlmap|nikto|nessus|masscan|zgrab|nuclei" $WEB_LOG 2>/dev/null | \
    awk -F'"' '{print $6}' | sort | uniq -c | sort -rn | head 10
```

---

## Part 4: Python Timeline Correlator

Save this as `/tmp/correlate.py` and run it:

```python
#!/usr/bin/env python3
import json
import re
import sys
from datetime import datetime

SURICATA = "/var/log/suricata/eve.json"
AUTH     = "/var/log/auth.log"
WEB      = "/var/log/nginx/access.log"
SUSPECT  = "/tmp/suspect_ips.txt"

# Load suspect IPs (empty set means show all)
try:
    suspects = set(open(SUSPECT).read().split())
except FileNotFoundError:
    suspects = set()

events = []

# Parse Suricata alerts
try:
    with open(SURICATA) as f:
        for line in f:
            try:
                e = json.loads(line.strip())
                if e.get("event_type") == "alert":
                    src = e.get("src_ip", "?")
                    if not suspects or src in suspects:
                        events.append({
                            "ts": e["timestamp"][:19],
                            "src": src,
                            "source": "SURICATA",
                            "detail": e.get("alert", {}).get("signature", "?")
                        })
            except (json.JSONDecodeError, KeyError):
                pass
except FileNotFoundError:
    pass

# Parse auth.log
try:
    year = datetime.now().year
    with open(AUTH) as f:
        for line in f:
            m = re.search(r"(\w{3} +\d+ \d+:\d+:\d+).*?(\d+\.\d+\.\d+\.\d+).*(Failed|Accepted)", line)
            if m:
                src = m.group(2)
                if not suspects or src in suspects:
                    try:
                        ts = datetime.strptime(f"{year} {m.group(1)}", "%Y %b %d %H:%M:%S")
                        events.append({
                            "ts": ts.strftime("%Y-%m-%dT%H:%M:%S"),
                            "src": src,
                            "source": "AUTH",
                            "detail": m.group(3) + " SSH"
                        })
                    except ValueError:
                        pass
except FileNotFoundError:
    pass

# Parse nginx access log
try:
    with open(WEB) as f:
        for line in f:
            m = re.match(r'(\S+) \S+ \S+ \[(.+?)\] "(\S+ \S+).*?" (\d+)', line)
            if m:
                src = m.group(1)
                code = int(m.group(4))
                if code >= 400 and (not suspects or src in suspects):
                    try:
                        ts = datetime.strptime(m.group(2).split()[0], "%d/%b/%Y:%H:%M:%S")
                        events.append({
                            "ts": ts.strftime("%Y-%m-%dT%H:%M:%S"),
                            "src": src,
                            "source": "WEB",
                            "detail": f"HTTP {code} {m.group(3)}"
                        })
                    except ValueError:
                        pass
except FileNotFoundError:
    pass

events.sort(key=lambda x: x["ts"])

print(f"\n{'TIMESTAMP':<20} {'SOURCE':<10} {'SRC IP':<18} DETAIL")
print("-" * 80)
for e in events[-100:]:
    print(f"{e['ts']:<20} {e['source']:<10} {e['src']:<18} {e['detail'][:50]}")

print(f"\nTotal correlated events: {len(events)}")
if suspects:
    print(f"Filtered to suspect IPs: {suspects}")
```

Run it:
```bash
python3 /tmp/correlate.py
```

---

## Part 5: Analyst Report

```
INCIDENT CORRELATION REPORT
============================
Date:
Analyst:

Attack source IP(s):

Attack chain (chronological):
  [timestamp] [SOURCE] [event]
  [timestamp] [SOURCE] [event]
  [timestamp] [SOURCE] [event]

Confirmed compromise: YES / NO / INCONCLUSIVE

Evidence:
  - Suricata alerts: Y / N — signatures:
  - Auth log hits:   Y / N — failed: X  successful: X
  - Web log hits:    Y / N — suspicious URIs:

Recommended immediate actions:
  1.
  2.
  3.
```

---

## Key Takeaway

Log correlation is not glamorous — it is grep, sort, uniq, and careful reading.
The timeline is the deliverable. When you can say "at 14:23 this IP triggered a port scan
alert in Suricata, then at 14:25 it had 47 failed SSH attempts in auth.log, then at 14:32
it hit the /admin path returning 403 in the web log", you have produced actionable
intelligence. That is the core of Tier 1 SOC work.

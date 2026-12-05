# Lab 02: TShark Packet Analysis — Security Workflow

**Prerequisite:** `02-tshark-tools-install.sh` complete  
**Time:** 45-60 minutes

---

## Objective

By the end of this lab you will:
- Capture live traffic from a network interface using TShark
- Apply display filters to isolate security-relevant traffic
- Identify suspicious patterns: port scans, unusual outbound connections, cleartext credentials
- Extract connection statistics and build a network baseline

---

## Setup

```bash
# Confirm TShark is installed
tshark --version

# List available interfaces
tshark -D

# Set your interface
IFACE=eth0   # adjust to match your output

# If permission denied: sudo usermod -aG wireshark $USER && newgrp wireshark
```

---

## Part 1: Capture and Save

```bash
# Capture 1,000 packets to a pcap file
tshark -i $IFACE -c 1000 -w /tmp/lab02.pcap

# Or capture for 60 seconds
tshark -i $IFACE -a duration:60 -w /tmp/lab02.pcap

# While capture runs in another terminal, generate traffic:
curl -s https://example.com > /dev/null
dig google.com
ping -c 3 8.8.8.8
```

---

## Part 2: Protocol Hierarchy

```bash
PCAP=/tmp/lab02.pcap

# See what protocols are present — always start here
tshark -r $PCAP -q -z io,phs
```

**Analyst questions:**
- Do you see any protocols you did not expect?
- Is there any cleartext protocol traffic (HTTP, FTP, Telnet)?
- What percentage of traffic is encrypted (TLS)?

---

## Part 3: Conversation Analysis

```bash
# Top TCP conversations
tshark -r $PCAP -q -z conv,tcp | sort -k7 -rn | head 20

# Top UDP conversations
tshark -r $PCAP -q -z conv,udp | head 10

# Endpoints — unique IPs and their byte counts
tshark -r $PCAP -q -z endpoints,ip | head 20
```

**What to look for:**
- Any internal host sending large amounts of data to an external IP
- Connections to unusual ports (not 80, 443, 53, 22)
- Many short connections to many different destinations (port scanning pattern)

---

## Part 4: DNS Analysis

```bash
# All DNS queries
tshark -r $PCAP -Y 'dns.flags.response==0' \
    -T fields -e ip.src -e dns.qry.name -e dns.qry.type \
    | sort | uniq -c | sort -rn | head 30

# Failed DNS lookups — NXDOMAIN (domain doesn't exist)
tshark -r $PCAP -Y 'dns.flags.rcode==3' \
    -T fields -e ip.src -e dns.qry.name | head 20

# High answer count per response (CDN or possible fast-flux)
tshark -r $PCAP -Y 'dns.count.answers > 5' \
    -T fields -e dns.qry.name -e dns.a | head 10
```

---

## Part 5: HTTP Traffic Analysis

```bash
# All HTTP requests
tshark -r $PCAP -Y 'http.request' \
    -T fields -e ip.src -e http.host -e http.request.method -e http.request.uri \
    | head 20

# HTTP errors (4xx/5xx)
tshark -r $PCAP -Y 'http.response.code >= 400' \
    -T fields -e ip.dst -e http.response.code -e http.server | head 20

# Cleartext POST data — potential credential leak
tshark -r $PCAP -Y 'http.request.method=="POST"' \
    -T fields -e ip.src -e http.host -e http.request.uri -e http.file_data \
    | head 10
```

---

## Part 6: Detect Suspicious Patterns

```bash
# SYN scan: many SYNs from same source to different ports
tshark -r $PCAP -Y 'tcp.flags.syn==1 and tcp.flags.ack==0' \
    -T fields -e ip.src -e tcp.dstport \
    | awk '{print $1}' | sort | uniq -c | sort -rn | head 10

# Outbound connections on unusual ports
tshark -r $PCAP \
    -Y 'tcp and tcp.flags.syn==1 and tcp.dstport > 1024 and tcp.dstport != 8080 and tcp.dstport != 8443' \
    -T fields -e ip.src -e ip.dst -e tcp.dstport \
    | sort | uniq -c | sort -rn | head 20

# ICMP flood indicator
tshark -r $PCAP -Y 'icmp and icmp.type==8' \
    -T fields -e ip.src -e ip.dst \
    | sort | uniq -c | sort -rn | head 10
```

---

## Part 7: TLS / Certificate Inspection

```bash
# Which servers is this machine talking to (SNI from ClientHello)
tshark -r $PCAP -Y 'tls.handshake.type==1' \
    -T fields -e ip.src -e ip.dst -e tls.handshake.extensions_server_name \
    | sort -u | head 20

# Check for downgraded TLS (below 1.2 is a red flag)
tshark -r $PCAP -Y 'tls.record.version < 0x0303' \
    -T fields -e ip.src -e ip.dst -e tls.record.version | head 10
# 0x0303 = TLS 1.2 | 0x0304 = TLS 1.3 | 0x0302 = TLS 1.1 (bad) | 0x0301 = TLS 1.0 (bad)
```

---

## Analyst Report Template

```
Date     :
Duration :
Interface:
Total pkts captured:

Protocol breakdown:
  -

Top 3 external IPs contacted:
  1.
  2.
  3.

Suspicious findings:
  -

Action items:
  -
```

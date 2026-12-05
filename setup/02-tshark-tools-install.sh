#!/usr/bin/env bash
# =============================================================
# 02-tshark-tools-install.sh
# TShark + Wireshark CLI tools installation
# SIEM-Simulations-Log-Analysis
# Compatible: Ubuntu 20.04 / 22.04 / 24.04, Debian 11/12
# =============================================================
set -euo pipefail

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
info() { echo -e "${GREEN}[INFO]${NC} $*"; }
step() { echo -e "\n${GREEN}══ $* ${NC}"; }

[[ $EUID -ne 0 ]] && { echo "Run as root: sudo $0"; exit 1; }

# ── 1. Install Wireshark suite (includes TShark) ─────────────
step "1. Installing Wireshark / TShark"
# Pre-answer the debconf prompt (allow non-root to capture)
echo "wireshark-common wireshark-common/install-setuid boolean true" | debconf-set-selections
DEBIAN_FRONTEND=noninteractive apt-get install -y wireshark tshark

info "TShark version: $(tshark --version 2>&1 | head -1)"

# ── 2. Add current user to wireshark group ───────────────────
step "2. Configuring non-root capture"
REAL_USER="${SUDO_USER:-$(logname 2>/dev/null || echo '')}"
if [[ -n "$REAL_USER" ]]; then
    usermod -aG wireshark "$REAL_USER"
    info "Added $REAL_USER to wireshark group"
    info "Log out and back in for group change to take effect"
fi

# ── 3. Install supporting tools ──────────────────────────────
step "3. Installing supporting packet tools"
apt-get install -y --no-install-recommends \
    tcpdump          `# Classic CLI packet capture` \
    nmap             `# Port scanner and NSE scripting` \
    netcat-openbsd   `# Network Swiss army knife` \
    net-tools        `# ifconfig, netstat (legacy but useful)` \
    iproute2         `# ip, ss (modern network tools)` \
    dnsutils         `# dig, nslookup, host` \
    curl wget        `# HTTP testing` \
    ngrep            `# Grep over network traffic` \
    p0f              `# Passive OS fingerprinting`

# ── 4. Install jq for JSON parsing (Suricata logs) ───────────
apt-get install -y jq
info "jq installed: $(jq --version)"

# ── Summary ──────────────────────────────────────────────────
echo -e "\n${GREEN}══════════════════════════════════════════════"
echo "  TShark & CLI Tools Installed"
echo "══════════════════════════════════════════════${NC}"
echo ""
echo "  TShark quick reference:"
echo "  tshark -i eth0                            # Live capture"
echo "  tshark -r capture.pcap                    # Read pcap"
echo "  tshark -r capture.pcap -Y 'http'          # Filter HTTP"
echo "  tshark -r capture.pcap -Y 'ip.addr==10.0.0.1' -T fields -e ip.src -e ip.dst -e tcp.dstport"
echo "  tshark -r capture.pcap -q -z io,phs       # Protocol hierarchy"
echo "  tshark -r capture.pcap -q -z conv,tcp     # TCP conversations"
echo ""
echo "  tcpdump quick reference:"
echo "  tcpdump -i eth0 -w capture.pcap"
echo "  tcpdump -r capture.pcap -n port 80"
echo "  tcpdump -r capture.pcap -n 'host 192.168.1.1 and port 443'"

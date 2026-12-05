#!/usr/bin/env bash
# =============================================================
# 03-zeek-install.sh
# Zeek Network Analysis Framework
# SIEM-Simulations-Log-Analysis
# Compatible: Ubuntu 20.04 / 22.04 / 24.04, Debian 11/12
# =============================================================
set -euo pipefail

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
info() { echo -e "${GREEN}[INFO]${NC} $*"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }
step() { echo -e "\n${GREEN}══ $* ${NC}"; }

[[ $EUID -ne 0 ]] && { echo "Run as root: sudo $0"; exit 1; }

# Detect Ubuntu/Debian codename
CODENAME=$(lsb_release -cs 2>/dev/null || echo "jammy")
ARCH=$(dpkg --print-architecture)

step "1. Adding Zeek repository (OpenSUSE Build Service)"
# Official Zeek packages from https://software.opensuse.org/download.html?project=security:zeek
echo "deb http://download.opensuse.org/repositories/security:/zeek/xUbuntu_$(lsb_release -rs)/ /" \
    > /etc/apt/sources.list.d/security:zeek.list
curl -fsSL "https://download.opensuse.org/repositories/security:zeek/xUbuntu_$(lsb_release -rs)/Release.key" \
    | gpg --dearmor | tee /etc/apt/trusted.gpg.d/security_zeek.gpg > /dev/null
apt-get update -qq

step "2. Installing Zeek"
apt-get install -y zeek || {
    warn "OpenSUSE repo failed — trying zeek binary via snap"
    snap install zeek || {
        warn "Snap also failed. Install Zeek manually from https://zeek.org/get-zeek"
        exit 1
    }
}

step "3. Adding Zeek to PATH"
ZEEK_PATH="/opt/zeek/bin"
if [[ -d "$ZEEK_PATH" ]]; then
    if ! grep -q "$ZEEK_PATH" /etc/environment; then
        sed -i "s|PATH=\"|PATH=\"$ZEEK_PATH:|" /etc/environment
        export PATH="$ZEEK_PATH:$PATH"
        info "Added $ZEEK_PATH to PATH"
    fi
fi

step "4. Verifying installation"
if command -v zeek &>/dev/null; then
    info "Zeek version: $(zeek --version 2>&1 | head -1)"
else
    warn "zeek not found in PATH — check installation"
fi

echo -e "\n${GREEN}══════════════════════════════════════════════"
echo "  Zeek Installed"
echo "══════════════════════════════════════════════${NC}"
echo ""
echo "  Zeek quick reference:"
echo "  zeek -r capture.pcap                      # Analyse a pcap"
echo "  zeek -i eth0                               # Live capture"
echo "  ls *.log                                   # View generated logs"
echo "  cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p proto duration"
echo "  cat dns.log  | zeek-cut query qtype_name answers"
echo "  cat http.log | zeek-cut id.orig_h method host uri resp_mime_types"
echo "  cat ssl.log  | zeek-cut id.orig_h id.resp_h version cipher"

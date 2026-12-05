#!/usr/bin/env bash
# =============================================================
# 01-suricata-install.sh
# Suricata IDS/IPS — Full Install & Configuration
# SIEM-Simulations-Log-Analysis
# Compatible: Ubuntu 20.04 / 22.04 / 24.04 LTS, Debian 11/12
# Run as root or with sudo
# =============================================================
set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
info()    { echo -e "${GREEN}[INFO]${NC} $*"; }
warn()    { echo -e "${YELLOW}[WARN]${NC} $*"; }
error()   { echo -e "${RED}[ERROR]${NC} $*"; exit 1; }
step()    { echo -e "\n${GREEN}══ $* ${NC}"; }

[[ $EUID -ne 0 ]] && error "Run as root: sudo $0"

INTERFACE=""          # leave empty to auto-detect
LOG_DIR="/var/log/suricata"
RULES_DIR="/etc/suricata/rules"
CONFIG_FILE="/etc/suricata/suricata.yaml"

# ── Detect primary network interface ─────────────────────────
detect_interface() {
    if [[ -n "$INTERFACE" ]]; then
        return
    fi
    INTERFACE=$(ip route | grep default | awk '{print $5}' | head -1)
    [[ -z "$INTERFACE" ]] && INTERFACE="eth0"
    info "Auto-detected interface: $INTERFACE"
}

# ── 1. Update & install dependencies ─────────────────────────
step "1. Installing dependencies"
apt-get update -qq
apt-get install -y --no-install-recommends \
    build-essential libpcap-dev libnet1-dev libyaml-dev libjansson-dev \
    libpcre2-dev libmagic-dev libcap-ng-dev liblz4-dev libssl-dev \
    zlib1g-dev pkg-config rustc cargo cbindgen python3-pip \
    software-properties-common curl wget jq git
info "Dependencies installed."

# ── 2. Add Suricata stable PPA and install ───────────────────
step "2. Installing Suricata from OISF PPA"
add-apt-repository -y ppa:oisf/suricata-stable
apt-get update -qq
apt-get install -y suricata suricata-update
info "Suricata installed: $(suricata --version 2>&1 | head -1)"

# ── 3. Update rulesets ───────────────────────────────────────
step "3. Downloading Emerging Threats Open ruleset"
suricata-update update-sources --quiet
suricata-update enable-source et/open --quiet
suricata-update --quiet
info "Rulesets updated."

# ── 4. Configure interface ───────────────────────────────────
step "4. Configuring Suricata for interface: $INTERFACE"
detect_interface

# Set interface in config
sed -i "s/interface: eth0/interface: $INTERFACE/" "$CONFIG_FILE" || true
# If not found, append af-packet section note
grep -q "interface: $INTERFACE" "$CONFIG_FILE" && \
    info "Interface set to $INTERFACE" || \
    warn "Manually set 'interface: $INTERFACE' in $CONFIG_FILE under af-packet"

# ── 5. Enable eve.json logging ───────────────────────────────
step "5. Ensuring eve.json (unified log) is enabled"
# Suricata 7.x has eve enabled by default; verify:
if grep -q "eve-log:" "$CONFIG_FILE"; then
    info "eve-log already configured in $CONFIG_FILE"
else
    warn "eve-log not found — check $CONFIG_FILE manually"
fi

# ── 6. Install community custom rules ────────────────────────
step "6. Copying custom local rules"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "$SCRIPT_DIR/../rules/local.rules" ]]; then
    cp "$SCRIPT_DIR/../rules/local.rules" "$RULES_DIR/local.rules"
    info "Custom rules copied to $RULES_DIR/local.rules"
else
    touch "$RULES_DIR/local.rules"
    warn "No local.rules found — created empty file at $RULES_DIR/local.rules"
fi

# Ensure local.rules is referenced in suricata.yaml
if ! grep -q "local.rules" "$CONFIG_FILE"; then
    sed -i '/rule-files:/a\  - local.rules' "$CONFIG_FILE"
    info "local.rules added to rule-files in $CONFIG_FILE"
fi

# ── 7. Test configuration ────────────────────────────────────
step "7. Testing Suricata configuration"
if suricata -T -c "$CONFIG_FILE" -v 2>&1 | grep -q "Configuration provided was successfully loaded"; then
    info "Configuration test PASSED"
else
    warn "Configuration test may have issues — check output above"
    suricata -T -c "$CONFIG_FILE" 2>&1 | tail -20
fi

# ── 8. Enable and start systemd service ─────────────────────
step "8. Starting Suricata service"
systemctl enable suricata
systemctl restart suricata
sleep 3
systemctl is-active suricata && info "Suricata is running." || warn "Suricata failed to start — check: journalctl -u suricata"

# ── 9. Set up logrotate ──────────────────────────────────────
step "9. Configuring log rotation"
cat > /etc/logrotate.d/suricata-custom << 'LOGROTATE'
/var/log/suricata/*.log /var/log/suricata/*.json {
    daily
    rotate 14
    compress
    delaycompress
    missingok
    notifempty
    postrotate
        /bin/kill -HUP $(cat /var/run/suricata.pid 2>/dev/null) 2>/dev/null || true
    endscript
}
LOGROTATE
info "Log rotation configured."

# ── Summary ──────────────────────────────────────────────────
echo -e "\n${GREEN}══════════════════════════════════════════════"
echo "  Suricata Installation Complete"
echo "══════════════════════════════════════════════${NC}"
echo "  Version     : $(suricata --version 2>&1 | head -1)"
echo "  Interface   : $INTERFACE"
echo "  Config      : $CONFIG_FILE"
echo "  Rules dir   : $RULES_DIR"
echo "  Logs        : $LOG_DIR/eve.json"
echo ""
echo "  Quick test commands:"
echo "  sudo suricata -r <file.pcap> -c $CONFIG_FILE -l /tmp/test/"
echo "  sudo tail -f $LOG_DIR/eve.json | jq ."
echo "  sudo systemctl status suricata"
echo ""
echo "  Read alerts:"
echo "  cat $LOG_DIR/eve.json | jq 'select(.event_type==\"alert\")'"

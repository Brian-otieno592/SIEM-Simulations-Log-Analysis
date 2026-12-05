#!/usr/bin/env bash
# =============================================================
# 04-environment-verify.sh
# Verify all SIEM lab tools are installed and functional
# SIEM-Simulations-Log-Analysis
# =============================================================
set -uo pipefail

GREEN='\033[0;32m'; RED='\033[0;31m'; YELLOW='\033[1;33m'; NC='\033[0m'
PASS=0; FAIL=0

check() {
    local label="$1"; local cmd="$2"
    if eval "$cmd" &>/dev/null; then
        echo -e "  ${GREEN}✓${NC} $label"
        ((PASS++))
    else
        echo -e "  ${RED}✗${NC} $label"
        ((FAIL++))
    fi
}

echo -e "\n${GREEN}══════════════════════════════════════════════"
echo "  SIEM Lab Environment Verification"
echo "══════════════════════════════════════════════${NC}"

echo -e "\n── Core Detection Tools ──────────────────────"
check "suricata installed"     "command -v suricata"
check "suricata service running" "systemctl is-active suricata"
check "suricata-update installed" "command -v suricata-update"
check "suricata config valid"  "suricata -T -c /etc/suricata/suricata.yaml 2>&1 | grep -q 'successfully loaded'"

echo -e "\n── Packet Analysis Tools ─────────────────────"
check "tshark installed"       "command -v tshark"
check "tcpdump installed"      "command -v tcpdump"
check "nmap installed"         "command -v nmap"
check "ngrep installed"        "command -v ngrep"

echo -e "\n── Network Utilities ─────────────────────────"
check "dig (dnsutils)"         "command -v dig"
check "curl installed"         "command -v curl"
check "ss (iproute2)"          "command -v ss"
check "ip (iproute2)"          "command -v ip"

echo -e "\n── Log Analysis Tools ────────────────────────"
check "jq installed"           "command -v jq"
check "python3 installed"      "command -v python3"

echo -e "\n── Optional Tools ────────────────────────────"
check "zeek installed"         "command -v zeek"
check "p0f installed"          "command -v p0f"

echo -e "\n── Eve.json Readable ─────────────────────────"
check "eve.json exists"        "test -f /var/log/suricata/eve.json"
check "eve.json valid JSON (sample)" "tail -1 /var/log/suricata/eve.json 2>/dev/null | jq . &>/dev/null"

echo -e "\n══════════════════════════════════════════════"
echo -e "  Results: ${GREEN}$PASS passed${NC} / ${RED}$FAIL failed${NC}"
echo -e "══════════════════════════════════════════════\n"

[[ $FAIL -gt 0 ]] && exit 1 || exit 0

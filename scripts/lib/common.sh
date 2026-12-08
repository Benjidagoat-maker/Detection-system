#!/usr/bin/env bash
# Shared shell utilities for the Detection-system IDS/IPS scripts.
# Intended to be sourced, not executed directly.

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    echo "Error: scripts/lib/common.sh must be sourced, not executed directly." >&2
    exit 1
fi

# Resolve project root dynamically regardless of caller working directory
PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[1]}")/.." && pwd)"
LOG_DIR="${IDS_LOG_DIR:-${PROJECT_ROOT}/logs}"
MODEL_DIR="${IDS_MODEL_DIR:-${PROJECT_ROOT}/models}"
REPORT_DIR="${IDS_REPORT_DIR:-${PROJECT_ROOT}/reports}"
CONFIG_DIR="${PROJECT_ROOT}/config"
RULES_DIR="${PROJECT_ROOT}/rules"

SURICATA_CONF_DIR="/etc/suricata"
SURICATA_RULES_DIR="/etc/suricata/rules"
SURICATA_LOG_DIR="/var/log/suricata"
SURICATA_EVE_LOG="${SURICATA_EVE_LOG:-${SURICATA_LOG_DIR}/eve.json}"

# Colors (disabled if non-interactive)
if [[ -t 1 ]]; then
    RED='\033[0;31m'
    GREEN='\033[0;32m'
    YELLOW='\033[1;33m'
    BLUE='\033[0;34m'
    CYAN='\033[0;36m'
    BOLD='\033[1m'
    NC='\033[0m'
else
    RED='' GREEN='' YELLOW='' BLUE='' CYAN='' BOLD='' NC=''
fi

log_info()  { printf "${BLUE}[INFO]${NC}  %s\n" "$*"; }
log_ok()    { printf "${GREEN}[OK]${NC}    %s\n" "$*"; }
log_warn()  { printf "${YELLOW}[WARN]${NC}  %s\n" "$*" >&2; }
log_err()   { printf "${RED}[ERROR]${NC} %s\n" "$*" >&2; }

ensure_dirs() {
    mkdir -p "${LOG_DIR}" "${MODEL_DIR}" "${REPORT_DIR}"
}

require_linux() {
    if [[ "$(uname -s)" != "Linux" ]]; then
        log_err "This script requires Linux (detected: $(uname -s))."
        exit 1
    fi
}

require_root() {
    if [[ "${EUID}" -ne 0 ]]; then
        log_err "Root privileges required. Re-run with sudo: sudo $0 $*"
        exit 1
    fi
}

require_cmd() {
    local missing=()
    for cmd in "$@"; do
        if ! command -v "${cmd}" >/dev/null 2>&1; then
            missing+=("${cmd}")
        fi
    done
    if [[ "${#missing[@]}" -gt 0 ]]; then
        log_err "Missing required command(s): ${missing[*]}"
        log_info "Run 'sudo ./scripts/setup_ids.sh' first or install the missing package(s)."
        exit 1
    fi
}

detect_default_interface() {
    local iface=""
    if command -v ip >/dev/null 2>&1; then
        iface="$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')"
        if [[ -z "${iface}" ]]; then
            iface="$(ip -o link show up 2>/dev/null | awk -F': ' '$2 != "lo" {print $2; exit}' | cut -d'@' -f1)"
        fi
    fi
    if [[ -z "${iface}" ]]; then
        iface="eth0"
    fi
    echo "${iface}"
}

validate_interface() {
    local iface="$1"
    if [[ -z "${iface}" ]]; then
        log_err "Network interface cannot be empty."
        exit 1
    fi
    if command -v ip >/dev/null 2>&1; then
        if ! ip link show "${iface}" >/dev/null 2>&1; then
            log_err "Network interface '${iface}' does not exist on this host."
            log_info "Available interfaces:"
            ip -o link show | awk -F': ' '{print "  - " $2}' >&2
            exit 1
        fi
    fi
}

get_interface_cidr() {
    local iface="$1"
    local cidr=""
    if command -v ip >/dev/null 2>&1; then
        cidr="$(ip -4 -o addr show dev "${iface}" 2>/dev/null | awk '{print $4; exit}')"
    fi
    if [[ -z "${cidr}" ]]; then
        echo "192.168.0.0/16,10.0.0.0/8,172.16.0.0/12,127.0.0.0/8"
    else
        echo "${cidr},127.0.0.0/8"
    fi
}

resolve_python_bin() {
    if [[ -x "${PROJECT_ROOT}/.venv/bin/python3" ]]; then
        echo "${PROJECT_ROOT}/.venv/bin/python3"
    elif [[ -x "${PROJECT_ROOT}/.venv/bin/python" ]]; then
        echo "${PROJECT_ROOT}/.venv/bin/python"
    elif command -v python3 >/dev/null 2>&1; then
        command -v python3
    else
        echo ""
    fi
}

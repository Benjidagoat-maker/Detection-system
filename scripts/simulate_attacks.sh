#!/usr/bin/env bash
# ==============================================================================
# Safe Lab Attack Simulation Suite
# Executes controlled Nmap scans, DoS/flood bursts, and suspicious behaviors
# against an authorized loopback or private-lab target ONLY.
# Logs ground-truth event timestamps to logs/sim_events.jsonl for comparison.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

TARGET="127.0.0.1"
HTTP_PORT=8888
SCENARIO="all"
AUTO_YES=false
ALLOW_PUBLIC=false
PAUSE_SECONDS=3

usage() {
    cat <<EOF
Usage: sudo $0 [OPTIONS]

SAFETY NOTICE: Run ONLY against your own loopback (127.0.0.1) or isolated
authorized lab VMs. Unauthorized scanning or flooding of external networks is illegal.

Options:
  -t, --target <ip>        Authorized lab target IP (default: 127.0.0.1)
  -p, --port <port>        Lab HTTP target port (default: 8888)
  -s, --scenario <name>    Scenario to run:
                             all | syn-scan | fin-xmas-null | udp-scan |
                             aggressive-scan | syn-flood | udp-flood |
                             icmp-flood | http-flood | suspicious | benign
  -y, --yes                Skip interactive safety confirmation prompt
      --pause <sec>        Seconds to pause between scenarios (default: 3)
      --allow-lab-ip       Allow non-RFC1918 IP (requires explicit authorization)
  -h, --help               Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -t|--target)       TARGET="${2:-}"; shift 2 ;;
        -p|--port)         HTTP_PORT="${2:-8888}"; shift 2 ;;
        -s|--scenario)     SCENARIO="${2:-all}"; shift 2 ;;
        -y|--yes)          AUTO_YES=true; shift ;;
        --pause)           PAUSE_SECONDS="${2:-3}"; shift 2 ;;
        --allow-lab-ip)    ALLOW_PUBLIC=true; shift ;;
        -h|--help)         usage; exit 0 ;;
        *) log_err "Unknown option: $1"; usage; exit 1 ;;
    esac
done

require_linux
require_root "$@"
ensure_dirs

PYTHON_BIN="$(resolve_python_bin)"
if [[ -z "${PYTHON_BIN}" ]]; then
    log_err "Python 3 not found. Run setup_ids.sh first."
    exit 1
fi

# Validate target IP safety
is_private_or_loopback() {
    local ip="$1"
    [[ "${ip}" =~ ^127\. ]] && return 0
    [[ "${ip}" =~ ^10\. ]] && return 0
    [[ "${ip}" =~ ^192\.168\. ]] && return 0
    [[ "${ip}" =~ ^172\.(1[6-9]|2[0-9]|3[0-1])\. ]] && return 0
    return 1
}

if ! is_private_or_loopback "${TARGET}" && [[ "${ALLOW_PUBLIC}" == "false" ]]; then
    log_err "SAFETY BLOCK: Target '${TARGET}' is not a loopback or RFC1918 private IP."
    log_err "Use 127.0.0.1 or a private lab IP (10.x, 172.16-31.x, 192.168.x)."
    exit 2
fi

echo -e "${YELLOW}${BOLD}"
echo "========================================================================"
echo "  AUTHORIZED LAB ATTACK SIMULATION - SAFETY & LEGAL NOTICE"
echo "========================================================================"
echo "  Target   : ${TARGET} (HTTP port ${HTTP_PORT})"
echo "  Scenario : ${SCENARIO}"
echo "  WARNING  : Execute ONLY on systems/networks you own or have written"
echo "             permission to test. Flood rates are lab-capped."
echo -e "========================================================================${NC}"

if [[ "${AUTO_YES}" == "false" ]]; then
    read -r -p "Confirm '${TARGET}' is an authorized lab target [y/N]: " reply
    if [[ ! "${reply}" =~ ^[Yy]$ ]]; then
        log_info "Simulation cancelled by user."
        exit 0
    fi
fi

SIM_LOG="${LOG_DIR}/sim_events.jsonl"
TARGET_PID=""

cleanup() {
    if [[ -n "${TARGET_PID}" ]] && kill -0 "${TARGET_PID}" 2>/dev/null; then
        kill "${TARGET_PID}" 2>/dev/null || true
    fi
}
trap cleanup EXIT

# If testing localhost, start temporary lab HTTP/4444 target so L7/stream rules fire cleanly
if [[ "${TARGET}" == "127.0.0.1" ]]; then
    log_info "Starting temporary local lab HTTP/TCP target on 127.0.0.1:${HTTP_PORT}..."
    "${PYTHON_BIN}" "${SCRIPT_DIR}/traffic_generator.py" local-server --target 127.0.0.1 --port "${HTTP_PORT}" --duration 300 >/dev/null 2>&1 &
    TARGET_PID=$!
    sleep 1
fi

record_event() {
    local phase="$1"
    local name="$2"
    local category="$3"
    local ts_iso ts_epoch
    ts_iso="$(date -u +"%Y-%m-%dT%H:%M:%S.%3NZ")"
    ts_epoch="$(date +%s.%N)"
    printf '{"timestamp":"%s","epoch":%s,"phase":"%s","scenario":"%s","category":"%s","target":"%s"}\n' \
        "${ts_iso}" "${ts_epoch}" "${phase}" "${name}" "${category}" "${TARGET}" >> "${SIM_LOG}"
}

run_scenario() {
    local name="$1"
    local category="$2"
    shift 2
    log_info ">>> Running scenario: ${BOLD}${name}${NC} (${category})"
    record_event "start" "${name}" "${category}"
    "$@" || log_warn "Scenario '${name}' exited with non-zero status (continuing)."
    record_event "end" "${name}" "${category}"
    log_ok "<<< Completed: ${name}"
    sleep "${PAUSE_SECONDS}"
}

do_benign() {
    "${PYTHON_BIN}" "${SCRIPT_DIR}/traffic_generator.py" benign --target "${TARGET}" --port "${HTTP_PORT}" --duration 8
}

do_syn_scan() {
    if command -v nmap >/dev/null 2>&1; then
        nmap -sS -Pn -T4 -p 20-25,80,443,4444,8000-8040,"${HTTP_PORT}" "${TARGET}" >/dev/null
    else
        "${PYTHON_BIN}" "${SCRIPT_DIR}/traffic_generator.py" raw-scan --target "${TARGET}" --scan-type syn --count 40
    fi
}

do_fin_xmas_null() {
    if command -v nmap >/dev/null 2>&1; then
        nmap -sF -Pn -T4 -p 8000-8015 "${TARGET}" >/dev/null || true
        nmap -sX -Pn -T4 -p 8000-8015 "${TARGET}" >/dev/null || true
        nmap -sN -Pn -T4 -p 8000-8015 "${TARGET}" >/dev/null || true
    else
        "${PYTHON_BIN}" "${SCRIPT_DIR}/traffic_generator.py" raw-scan --target "${TARGET}" --scan-type fin --count 15
        "${PYTHON_BIN}" "${SCRIPT_DIR}/traffic_generator.py" raw-scan --target "${TARGET}" --scan-type xmas --count 15
        "${PYTHON_BIN}" "${SCRIPT_DIR}/traffic_generator.py" raw-scan --target "${TARGET}" --scan-type null --count 15
    fi
}

do_udp_scan() {
    if command -v nmap >/dev/null 2>&1; then
        nmap -sU -Pn -T4 -p 53,67,123,161,500,514,1900,5353,9000-9025 "${TARGET}" >/dev/null || true
    else
        "${PYTHON_BIN}" "${SCRIPT_DIR}/traffic_generator.py" udp-flood --target "${TARGET}" --port 9005 --count 40 --delay 0.01
    fi
}

do_aggressive_scan() {
    if command -v nmap >/dev/null 2>&1; then
        nmap -A -Pn -T4 -p "${HTTP_PORT}",22,80,443 "${TARGET}" >/dev/null || true
    fi
    "${PYTHON_BIN}" "${SCRIPT_DIR}/traffic_generator.py" http-flood --target "${TARGET}" --port "${HTTP_PORT}" --count 10 --delay 0.01 2>/dev/null || true
}

do_syn_flood() {
    if command -v hping3 >/dev/null 2>&1; then
        timeout 3 hping3 -S -p "${HTTP_PORT}" --fast -c 250 "${TARGET}" >/dev/null 2>&1 || true
    else
        "${PYTHON_BIN}" "${SCRIPT_DIR}/traffic_generator.py" syn-flood --target "${TARGET}" --port "${HTTP_PORT}" --count 250 --delay 0.001
    fi
}

do_udp_flood() {
    "${PYTHON_BIN}" "${SCRIPT_DIR}/traffic_generator.py" udp-flood --target "${TARGET}" --port 9999 --count 300 --delay 0.001
}

do_icmp_flood() {
    "${PYTHON_BIN}" "${SCRIPT_DIR}/traffic_generator.py" icmp-flood --target "${TARGET}" --count 120 --delay 0.002
}

do_http_flood() {
    "${PYTHON_BIN}" "${SCRIPT_DIR}/traffic_generator.py" http-flood --target "${TARGET}" --port "${HTTP_PORT}" --count 120
}

do_suspicious() {
    "${PYTHON_BIN}" "${SCRIPT_DIR}/traffic_generator.py" suspicious --target "${TARGET}" --port "${HTTP_PORT}"
}

case "${SCENARIO}" in
    benign)          run_scenario "benign_baseline" "benign" do_benign ;;
    syn-scan)        run_scenario "nmap_syn_scan" "port_scan" do_syn_scan ;;
    fin-xmas-null)   run_scenario "nmap_fin_xmas_null" "port_scan" do_fin_xmas_null ;;
    udp-scan)        run_scenario "nmap_udp_scan" "port_scan" do_udp_scan ;;
    aggressive-scan) run_scenario "nmap_aggressive_scan" "aggressive_scan" do_aggressive_scan ;;
    syn-flood)       run_scenario "tcp_syn_flood" "dos_flood" do_syn_flood ;;
    udp-flood)       run_scenario "udp_flood" "dos_flood" do_udp_flood ;;
    icmp-flood)      run_scenario "icmp_flood" "dos_flood" do_icmp_flood ;;
    http-flood)      run_scenario "http_get_flood" "dos_flood" do_http_flood ;;
    suspicious)      run_scenario "suspicious_behavior" "suspicious_behavior" do_suspicious ;;
    all)
        run_scenario "benign_baseline"      "benign"              do_benign
        run_scenario "nmap_syn_scan"        "port_scan"           do_syn_scan
        run_scenario "nmap_fin_xmas_null"   "port_scan"           do_fin_xmas_null
        run_scenario "nmap_udp_scan"        "port_scan"           do_udp_scan
        run_scenario "nmap_aggressive_scan" "aggressive_scan"     do_aggressive_scan
        run_scenario "tcp_syn_flood"        "dos_flood"           do_syn_flood
        run_scenario "udp_flood"            "dos_flood"           do_udp_flood
        run_scenario "icmp_flood"           "dos_flood"           do_icmp_flood
        run_scenario "http_get_flood"       "dos_flood"           do_http_flood
        run_scenario "suspicious_behavior"  "suspicious_behavior" do_suspicious
        ;;
    *)
        log_err "Unknown scenario: ${SCENARIO}"
        usage
        exit 1
        ;;
esac

log_ok "Simulation suite finished. Ground-truth log: ${SIM_LOG}"

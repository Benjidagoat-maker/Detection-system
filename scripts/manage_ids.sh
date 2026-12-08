#!/usr/bin/env bash
# ==============================================================================
# Suricata IDS/IPS Service & Mode Manager
# Supports passive IDS (AF_PACKET) and inline IPS (NFQUEUE with SSH-safe bypass)
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

PID_FILE="/run/suricata-detection-system.pid"
STATE_FILE="/run/suricata-detection-system.state"
IPT_COMMENT="detection-system-ips"

ACTION="${1:-}"
if [[ -z "${ACTION}" ]]; then
    ACTION="help"
else
    shift
fi

MODE="ids"
INTERFACE=""
NFQUEUE_ID=0
INCLUDE_LO=false
EXTRA_TAIL_LINES=20

usage() {
    cat <<EOF
Usage: sudo $0 <command> [OPTIONS]

Commands:
  start         Start Suricata in IDS (AF_PACKET) or IPS (NFQUEUE) mode
  stop          Stop Suricata and cleanly remove any IPS NFQUEUE firewall rules
  restart       Stop and start Suricata with specified options
  status        Display engine status, active mode, rules, and recent alerts
  test-config   Run 'suricata -T' against the active configuration
  logs          Tail the last N alerts from ${SURICATA_EVE_LOG}

Options:
  --mode <ids|ips>        Operating mode (default: ids)
  -i, --interface <iface> Interface for IDS mode (default: configured/auto-detected)
  -q, --nfqueue-id <id>   NFQUEUE number for IPS mode (default: 0)
  --include-lo            Also route loopback traffic through NFQUEUE in IPS mode
  -n, --lines <N>         Number of recent alerts for 'logs' (default: 20)
  -h, --help              Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --mode)        MODE="${2:-}"; shift 2 ;;
        -i|--interface) INTERFACE="${2:-}"; shift 2 ;;
        -q|--nfqueue-id) NFQUEUE_ID="${2:-0}"; shift 2 ;;
        --include-lo)  INCLUDE_LO=true; shift ;;
        -n|--lines)    EXTRA_TAIL_LINES="${2:-20}"; shift 2 ;;
        -h|--help)     usage; exit 0 ;;
        *) log_err "Unknown option: $1"; usage; exit 1 ;;
    esac
done

cleanup_ips_iptables() {
    if ! command -v iptables >/dev/null 2>&1; then
        return 0
    fi
    local chain
    for chain in INPUT OUTPUT FORWARD; do
        # Delete matching rules repeatedly until none remain
        while iptables -S "${chain}" 2>/dev/null | grep -q "${IPT_COMMENT}"; do
            local rule_spec
            rule_spec="$(iptables -S "${chain}" | grep "${IPT_COMMENT}" | head -n1 | sed "s/^-A ${chain} //")"
            # shellcheck disable=SC2086
            iptables -D "${chain}" ${rule_spec} 2>/dev/null || break
        done
    done
    log_info "Cleaned up IPS NFQUEUE iptables rules."
}

setup_ips_iptables() {
    require_cmd iptables
    cleanup_ips_iptables

    log_info "Configuring SSH-safe NFQUEUE (${NFQUEUE_ID}) iptables rules..."
    # 1. Always exempt SSH (port 22) so operators never lose remote access
    iptables -I INPUT  1 -p tcp --dport 22 -m comment --comment "${IPT_COMMENT}" -j ACCEPT
    iptables -I OUTPUT 1 -p tcp --sport 22 -m comment --comment "${IPT_COMMENT}" -j ACCEPT

    # 2. Loopback handling (bypass by default unless --include-lo is requested for local IPS demo)
    if [[ "${INCLUDE_LO}" == "false" ]]; then
        iptables -I INPUT  2 -i lo -m comment --comment "${IPT_COMMENT}" -j ACCEPT
        iptables -I OUTPUT 2 -o lo -m comment --comment "${IPT_COMMENT}" -j ACCEPT
    fi

    # 3. Send remaining traffic to NFQUEUE with --queue-bypass (fail-open safety)
    iptables -A INPUT   -m comment --comment "${IPT_COMMENT}" -j NFQUEUE --queue-num "${NFQUEUE_ID}" --queue-bypass
    iptables -A OUTPUT  -m comment --comment "${IPT_COMMENT}" -j NFQUEUE --queue-num "${NFQUEUE_ID}" --queue-bypass
    iptables -A FORWARD -m comment --comment "${IPT_COMMENT}" -j NFQUEUE --queue-num "${NFQUEUE_ID}" --queue-bypass
    log_ok "IPS NFQUEUE rules active (SSH port 22 exempted, --queue-bypass enabled)."
}

switch_rule_profile() {
    local target_mode="$1"
    local rule_file="custom-ids.rules"
    if [[ "${target_mode}" == "ips" ]]; then
        rule_file="custom-ips.rules"
    fi

    if [[ ! -f "${SURICATA_CONF_DIR}/suricata.yaml" ]]; then
        log_err "${SURICATA_CONF_DIR}/suricata.yaml not found. Run 'sudo ./scripts/setup_ids.sh' first."
        exit 1
    fi

    # Swap custom-ids.rules <-> custom-ips.rules cleanly
    sed -i -E "s|^([[:space:]]*-[[:space:]]*)custom-(ids|ips)\.rules|\1${rule_file}|" "${SURICATA_CONF_DIR}/suricata.yaml"
    log_info "Active custom rule profile: ${rule_file}"
}

is_running() {
    if [[ -f "${PID_FILE}" ]]; then
        local pid
        pid="$(cat "${PID_FILE}" 2>/dev/null || true)"
        if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
            return 0
        fi
    fi
    return 1
}

stop_suricata() {
    cleanup_ips_iptables
    if is_running; then
        local pid
        pid="$(cat "${PID_FILE}")"
        log_info "Stopping Suricata (PID ${pid})..."
        kill "${pid}" 2>/dev/null || true
        for _ in $(seq 1 15); do
            if ! kill -0 "${pid}" 2>/dev/null; then
                break
            fi
            sleep 0.5
        done
        if kill -0 "${pid}" 2>/dev/null; then
            log_warn "Suricata did not exit gracefully; sending SIGKILL."
            kill -9 "${pid}" 2>/dev/null || true
        fi
        rm -f "${PID_FILE}" "${STATE_FILE}"
        log_ok "Suricata stopped."
    else
        # Also stop system service if active
        if systemctl is-active --quiet suricata 2>/dev/null; then
            systemctl stop suricata
            log_ok "Stopped systemd suricata service."
        else
            log_info "Suricata is not running."
        fi
        rm -f "${PID_FILE}" "${STATE_FILE}"
    fi
}

start_suricata() {
    if [[ "${MODE}" != "ids" && "${MODE}" != "ips" ]]; then
        log_err "Invalid mode '${MODE}'. Must be 'ids' or 'ips'."
        exit 1
    fi

    if [[ -z "${INTERFACE}" ]]; then
        if [[ -f "${SURICATA_CONF_DIR}/.detection-system.env" ]]; then
            # shellcheck disable=SC1090
            source "${SURICATA_CONF_DIR}/.detection-system.env"
        fi
        INTERFACE="${INTERFACE:-$(detect_default_interface)}"
    fi
    validate_interface "${INTERFACE}"

    if is_running; then
        log_warn "Suricata is already running (PID $(cat "${PID_FILE}")). Use 'restart' or 'stop' first."
        exit 0
    fi

    # Ensure systemd suricata isn't holding locks/ports
    systemctl stop suricata 2>/dev/null || true
    rm -f "${PID_FILE}"
    mkdir -p "${SURICATA_LOG_DIR}"

    switch_rule_profile "${MODE}"

    log_info "Validating Suricata configuration..."
    suricata -T -c "${SURICATA_CONF_DIR}/suricata.yaml" -l "${SURICATA_LOG_DIR}" >/dev/null

    if [[ "${MODE}" == "ids" ]]; then
        log_info "Starting Suricata in passive IDS mode (AF_PACKET on ${INTERFACE} + lo)..."
        suricata -D \
            --pidfile "${PID_FILE}" \
            -c "${SURICATA_CONF_DIR}/suricata.yaml" \
            -l "${SURICATA_LOG_DIR}" \
            --af-packet
    else
        trap 'cleanup_ips_iptables' ERR
        setup_ips_iptables
        log_info "Starting Suricata in inline IPS mode (NFQUEUE ${NFQUEUE_ID})..."
        suricata -D \
            --pidfile "${PID_FILE}" \
            -c "${SURICATA_CONF_DIR}/suricata.yaml" \
            -l "${SURICATA_LOG_DIR}" \
            -q "${NFQUEUE_ID}"
        trap - ERR
    fi

    sleep 1
    if is_running; then
        cat > "${STATE_FILE}" <<EOF
MODE=${MODE}
INTERFACE=${INTERFACE}
NFQUEUE_ID=${NFQUEUE_ID}
STARTED_AT=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
EOF
        log_ok "Suricata started in ${MODE^^} mode (PID $(cat "${PID_FILE}"))."
    else
        cleanup_ips_iptables
        log_err "Suricata failed to start. Check ${SURICATA_LOG_DIR}/suricata.log."
        tail -n 20 "${SURICATA_LOG_DIR}/suricata.log" 2>/dev/null || true
        exit 1
    fi
}

show_status() {
    echo -e "${BOLD}=== Suricata IDS/IPS Status ===${NC}"
    if is_running; then
        local pid
        pid="$(cat "${PID_FILE}")"
        echo -e "Engine Status : ${GREEN}RUNNING${NC} (PID ${pid})"
        if [[ -f "${STATE_FILE}" ]]; then
            # shellcheck disable=SC1090
            source "${STATE_FILE}"
            echo "Mode          : ${MODE^^}"
            echo "Interface     : ${INTERFACE}"
            echo "Started At    : ${STARTED_AT}"
        fi
    else
        echo -e "Engine Status : ${YELLOW}STOPPED${NC}"
    fi

    local custom_rule_count=0
    if [[ -f "${SURICATA_RULES_DIR}/custom-ids.rules" ]]; then
        custom_rule_count="$(grep -cE '^(alert|drop|reject|pass)' "${SURICATA_RULES_DIR}/custom-ids.rules" || true)"
    fi
    echo "Custom Rules  : ${custom_rule_count}"

    if command -v iptables >/dev/null 2>&1; then
        local nfq_count
        nfq_count="$(iptables -S 2>/dev/null | grep -c "${IPT_COMMENT}" || true)"
        echo "IPS NFQ Rules : ${nfq_count}"
    fi

    if [[ -f "${SURICATA_EVE_LOG}" ]]; then
        local total_alerts
        total_alerts="$(grep -c '"event_type":"alert"' "${SURICATA_EVE_LOG}" 2>/dev/null || echo 0)"
        echo "Logged Alerts : ${total_alerts} (${SURICATA_EVE_LOG})"
        echo ""
        echo -e "${BOLD}Recent Alerts (last 5):${NC}"
        if command -v jq >/dev/null 2>&1; then
            grep '"event_type":"alert"' "${SURICATA_EVE_LOG}" 2>/dev/null | tail -n 5 | \
                jq -r '"\(.timestamp) [\(.alert.action // "allowed")] SID:\(.alert.signature_id) \(.src_ip):\(.src_port // "-") -> \(.dest_ip):\(.dest_port // "-") | \(.alert.signature)"' || true
        else
            grep '"event_type":"alert"' "${SURICATA_EVE_LOG}" 2>/dev/null | tail -n 5 || true
        fi
    else
        echo "EVE Log       : Not created yet (${SURICATA_EVE_LOG})"
    fi
}

case "${ACTION}" in
    start)
        require_linux
        require_root start "$@"
        require_cmd suricata
        start_suricata
        ;;
    stop)
        require_linux
        require_root stop "$@"
        stop_suricata
        ;;
    restart)
        require_linux
        require_root restart "$@"
        require_cmd suricata
        stop_suricata
        start_suricata
        ;;
    status)
        require_linux
        show_status
        ;;
    test-config)
        require_linux
        require_root test-config "$@"
        require_cmd suricata
        suricata -T -c "${SURICATA_CONF_DIR}/suricata.yaml" -l "${SURICATA_LOG_DIR}"
        ;;
    logs)
        if [[ ! -f "${SURICATA_EVE_LOG}" ]]; then
            log_warn "No EVE log found at ${SURICATA_EVE_LOG}"
            exit 0
        fi
        if command -v jq >/dev/null 2>&1; then
            grep '"event_type":"alert"' "${SURICATA_EVE_LOG}" | tail -n "${EXTRA_TAIL_LINES}" | \
                jq -r '"\(.timestamp) [\(.alert.action // "alert")] SID:\(.alert.signature_id) \(.src_ip) -> \(.dest_ip):\(.dest_port // "-") | \(.alert.signature)"'
        else
            grep '"event_type":"alert"' "${SURICATA_EVE_LOG}" | tail -n "${EXTRA_TAIL_LINES}"
        fi
        ;;
    help|-h|--help)
        usage
        ;;
    *)
        log_err "Unknown command: ${ACTION}"
        usage
        exit 1
        ;;
esac

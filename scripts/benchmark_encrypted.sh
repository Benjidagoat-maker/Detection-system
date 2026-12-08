#!/usr/bin/env bash
# ==============================================================================
# Encrypted vs. Plaintext Traffic IDS Performance Benchmark Runner
#
# Measures CPU, memory, packet drop rate, throughput, request latency, and
# L7 signature detection visibility on Plaintext HTTP vs. TLS 1.3 HTTPS.
# Optionally runs an iperf3 bulk TCP baseline and supports tcpreplay PCAPs.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

INTERFACE="lo"
DURATION=10
CONCURRENCY=8
RUN_IPERF=true
PCAP_PLAIN=""
PCAP_TLS=""

usage() {
    cat <<EOF
Usage: sudo $0 [OPTIONS]

Options:
  -i, --interface <iface>   Interface to monitor (default: lo)
  -d, --duration <sec>      Seconds per benchmark phase (default: 10)
  -c, --concurrency <N>     Concurrent HTTP/TLS clients (default: 8)
      --no-iperf            Skip iperf3 bulk TCP baseline
      --pcap-plain <file>   Optional plaintext PCAP to replay via tcpreplay
      --pcap-tls <file>     Optional TLS PCAP to replay via tcpreplay
  -h, --help                Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -i|--interface)   INTERFACE="${2:-lo}"; shift 2 ;;
        -d|--duration)    DURATION="${2:-10}"; shift 2 ;;
        -c|--concurrency) CONCURRENCY="${2:-8}"; shift 2 ;;
        --no-iperf)       RUN_IPERF=false; shift ;;
        --pcap-plain)     PCAP_PLAIN="${2:-}"; shift 2 ;;
        --pcap-tls)       PCAP_TLS="${2:-}"; shift 2 ;;
        -h|--help)        usage; exit 0 ;;
        *) log_err "Unknown option: $1"; usage; exit 1 ;;
    esac
done

require_linux
require_root "$@"
require_cmd openssl python3
ensure_dirs

PYTHON_BIN="$(resolve_python_bin)"
if [[ -z "${PYTHON_BIN}" ]]; then
    log_err "Python 3 not found."
    exit 1
fi

PID_FILE="/run/suricata-detection-system.pid"
SURICATA_PID=""
if [[ -f "${PID_FILE}" ]]; then
    SURICATA_PID="$(cat "${PID_FILE}" 2>/dev/null || true)"
fi
if [[ -z "${SURICATA_PID}" ]] || ! kill -0 "${SURICATA_PID}" 2>/dev/null; then
    log_warn "Suricata is not running via manage_ids.sh; starting Suricata in IDS mode for benchmark..."
    "${SCRIPT_DIR}/manage_ids.sh" start --mode ids --interface "${INTERFACE}"
    SURICATA_PID="$(cat "${PID_FILE}")"
fi

TMP_DIR="$(mktemp -d /tmp/ids-bench-XXXXXX)"
IPERF_PID=""
cleanup() {
    if [[ -n "${IPERF_PID}" ]] && kill -0 "${IPERF_PID}" 2>/dev/null; then
        kill "${IPERF_PID}" 2>/dev/null || true
    fi
    rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

log_info "Generating ephemeral self-signed TLS certificate for lab benchmark..."
openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "${TMP_DIR}/server.key" \
    -out "${TMP_DIR}/server.crt" \
    -days 1 -subj "/CN=127.0.0.1" >/dev/null 2>&1

IPERF_JSON_ARG=()
if [[ "${RUN_IPERF}" == "true" ]] && command -v iperf3 >/dev/null 2>&1; then
    log_info "Running iperf3 bulk TCP baseline (5s) on 127.0.0.1..."
    iperf3 -s -1 -p 15201 >/dev/null 2>&1 &
    IPERF_PID=$!
    sleep 0.6
    if iperf3 -c 127.0.0.1 -p 15201 -t 5 -J > "${TMP_DIR}/iperf3.json" 2>/dev/null; then
        IPERF_JSON_ARG=(--iperf-json "${TMP_DIR}/iperf3.json")
    else
        log_warn "iperf3 run failed; continuing with HTTP/TLS benchmark."
    fi
fi

# Optional PCAP replay phase if user supplies PCAPs and tcpreplay is installed
if [[ -n "${PCAP_PLAIN}" && -n "${PCAP_TLS}" ]]; then
    if command -v tcpreplay >/dev/null 2>&1; then
        log_info "Replaying plaintext PCAP (${PCAP_PLAIN}) on ${INTERFACE}..."
        tcpreplay --intf1="${INTERFACE}" --topspeed "${PCAP_PLAIN}" || true
        sleep 2
        log_info "Replaying TLS PCAP (${PCAP_TLS}) on ${INTERFACE}..."
        tcpreplay --intf1="${INTERFACE}" --topspeed "${PCAP_TLS}" || true
        sleep 2
    else
        log_warn "tcpreplay not installed; skipping PCAP replay."
    fi
fi

log_info "Executing Plaintext HTTP vs. Encrypted TLS/HTTPS benchmark..."
"${PYTHON_BIN}" "${SCRIPT_DIR}/benchmark_report.py" \
    --duration "${DURATION}" \
    --concurrency "${CONCURRENCY}" \
    --cert "${TMP_DIR}/server.crt" \
    --key "${TMP_DIR}/server.key" \
    --suricata-pid "${SURICATA_PID}" \
    --eve "${SURICATA_EVE_LOG}" \
    "${IPERF_JSON_ARG[@]}"

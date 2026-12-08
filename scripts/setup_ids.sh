#!/usr/bin/env bash
# ==============================================================================
# Automated Linux IDS/IPS Setup Script (Ubuntu/Debian)
# Installs Suricata (primary), optional Snort 3, attack-sim & benchmark tools,
# Python virtualenv dependencies, and deploys project configs/rules.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

INTERFACE=""
HOME_NET=""
WITH_ET_RULES=false
WITH_SNORT=false
SKIP_APT=false

usage() {
    cat <<EOF
Usage: sudo $0 [OPTIONS]

Options:
  -i, --interface <iface>   Network interface to monitor (default: auto-detected)
  -n, --home-net <cidr>     HOME_NET CIDR list (default: interface subnet + loopback)
      --with-et-rules       Run suricata-update to include Emerging Threats Open rules
      --with-snort          Also install Snort (if available) and deploy Snort template
      --skip-apt            Skip apt package installation and only redeploy configs/rules
  -h, --help                Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -i|--interface) INTERFACE="${2:-}"; shift 2 ;;
        -n|--home-net)  HOME_NET="${2:-}"; shift 2 ;;
        --with-et-rules) WITH_ET_RULES=true; shift ;;
        --with-snort)    WITH_SNORT=true; shift ;;
        --skip-apt)      SKIP_APT=true; shift ;;
        -h|--help)       usage; exit 0 ;;
        *) log_err "Unknown option: $1"; usage; exit 1 ;;
    esac
done

require_linux
require_root "$@"
ensure_dirs

if [[ -z "${INTERFACE}" ]]; then
    INTERFACE="$(detect_default_interface)"
fi
validate_interface "${INTERFACE}"

if [[ -z "${HOME_NET}" ]]; then
    HOME_NET="$(get_interface_cidr "${INTERFACE}")"
fi

log_info "Project Root : ${PROJECT_ROOT}"
log_info "Interface    : ${INTERFACE}"
log_info "HOME_NET     : ${HOME_NET}"

# ------------------------------------------------------------------------------
# 1. Install OS Packages (Ubuntu / Debian)
# ------------------------------------------------------------------------------
if [[ "${SKIP_APT}" == "false" ]]; then
    if ! command -v apt-get >/dev/null 2>&1; then
        log_err "apt-get not found. This installer targets Ubuntu/Debian."
        log_info "Install suricata, nmap, iperf3, curl, openssl, python3-venv manually, then re-run with --skip-apt."
        exit 1
    fi

    export DEBIAN_FRONTEND=noninteractive
    log_info "Updating apt package index..."
    apt-get update -qq

    CORE_PKGS=(
        suricata
        nmap
        iperf3
        curl
        openssl
        tcpdump
        iptables
        ethtool
        jq
        python3
        python3-venv
        python3-pip
    )

    log_info "Installing core IDS, traffic, and Python packages..."
    apt-get install -y --no-install-recommends "${CORE_PKGS[@]}"

    # Optional packages (best-effort across Ubuntu/Debian versions)
    for opt_pkg in suricata-update hping3 tcpreplay net-tools; do
        if apt-cache show "${opt_pkg}" >/dev/null 2>&1; then
            apt-get install -y --no-install-recommends "${opt_pkg}" || log_warn "Could not install optional package: ${opt_pkg}"
        else
            log_warn "Optional package '${opt_pkg}' not found in apt repositories; skipping."
        fi
    done

    if [[ "${WITH_SNORT}" == "true" ]]; then
        if apt-cache show snort >/dev/null 2>&1; then
            log_info "Installing Snort..."
            apt-get install -y --no-install-recommends snort || log_warn "Snort installation failed; see docs/snort_notes.md for source build."
        else
            log_warn "Snort package unavailable in default apt repos; see docs/snort_notes.md for Snort 3 setup."
        fi
    fi
else
    log_info "Skipping apt installation (--skip-apt)."
    require_cmd suricata python3
fi

# ------------------------------------------------------------------------------
# 2. Setup Python Virtual Environment
# ------------------------------------------------------------------------------
VENV_DIR="${PROJECT_ROOT}/.venv"
if [[ ! -d "${VENV_DIR}" ]]; then
    log_info "Creating Python virtual environment at ${VENV_DIR}..."
    python3 -m venv "${VENV_DIR}"
fi

log_info "Installing Python dependencies into ${VENV_DIR}..."
"${VENV_DIR}/bin/pip" install --upgrade pip -q
"${VENV_DIR}/bin/pip" install -r "${PROJECT_ROOT}/requirements.txt" -q
log_ok "Python dependencies installed."

# ------------------------------------------------------------------------------
# 3. Deploy Suricata Configuration & Custom Rules
# ------------------------------------------------------------------------------
mkdir -p "${SURICATA_CONF_DIR}" "${SURICATA_RULES_DIR}" "${SURICATA_LOG_DIR}"

if [[ -f "${SURICATA_CONF_DIR}/suricata.yaml" && ! -f "${SURICATA_CONF_DIR}/suricata.yaml.orig" ]]; then
    cp "${SURICATA_CONF_DIR}/suricata.yaml" "${SURICATA_CONF_DIR}/suricata.yaml.orig"
    log_info "Backed up original suricata.yaml to suricata.yaml.orig"
fi

# Ensure classification & reference configs exist
for cfg_file in classification.config reference.config; do
    if [[ ! -f "${SURICATA_CONF_DIR}/${cfg_file}" ]]; then
        touch "${SURICATA_CONF_DIR}/${cfg_file}"
        log_warn "Created empty ${SURICATA_CONF_DIR}/${cfg_file}"
    fi
done

cp "${RULES_DIR}/custom-ids.rules" "${SURICATA_RULES_DIR}/custom-ids.rules"
cp "${RULES_DIR}/custom-ips.rules" "${SURICATA_RULES_DIR}/custom-ips.rules"
cp "${CONFIG_DIR}/suricata/threshold.config" "${SURICATA_CONF_DIR}/threshold.config"

EXTRA_RULES=""
if [[ "${WITH_ET_RULES}" == "true" ]] && command -v suricata-update >/dev/null 2>&1; then
    log_info "Updating Emerging Threats Open rules via suricata-update..."
    if suricata-update --no-test; then
        if [[ -f /var/lib/suricata/rules/suricata.rules ]]; then
            cp /var/lib/suricata/rules/suricata.rules "${SURICATA_RULES_DIR}/suricata.rules"
            EXTRA_RULES="  - suricata.rules"
            log_ok "Emerging Threats Open rules deployed."
        fi
    else
        log_warn "suricata-update failed (offline or network restricted); continuing with custom rules only."
    fi
fi

# Render template
sed -e "s|__HOME_NET__|${HOME_NET}|g" \
    -e "s|__INTERFACE__|${INTERFACE}|g" \
    -e "s|__EXTRA_RULE_FILES__|${EXTRA_RULES}|g" \
    "${CONFIG_DIR}/suricata/suricata.yaml.tmpl" > "${SURICATA_CONF_DIR}/suricata.yaml"

# Save rendered metadata for manage_ids.sh
cat > "${SURICATA_CONF_DIR}/.detection-system.env" <<EOF
INTERFACE=${INTERFACE}
HOME_NET=${HOME_NET}
EXTRA_RULES=${EXTRA_RULES}
EOF

# Deploy Snort template if Snort directory exists or --with-snort passed
if [[ -d /etc/snort || "${WITH_SNORT}" == "true" ]]; then
    mkdir -p /etc/snort/rules
    cp "${RULES_DIR}/snort-local.rules" /etc/snort/rules/snort-local.rules
    sed -e "s|__HOME_NET__|${HOME_NET}|g" \
        -e "s|__INTERFACE__|${INTERFACE}|g" \
        "${CONFIG_DIR}/snort/snort.lua.tmpl" > /etc/snort/snort.lua
    log_ok "Snort template and rules deployed to /etc/snort/."
fi

# ------------------------------------------------------------------------------
# 4. Tune NIC Offloading & Validate Suricata Config
# ------------------------------------------------------------------------------
if command -v ethtool >/dev/null 2>&1 && [[ "${INTERFACE}" != "lo" ]]; then
    ethtool -K "${INTERFACE}" gro off lro off tso off 2>/dev/null || true
    log_info "Attempted to disable GRO/LRO/TSO offloading on ${INTERFACE} for accurate packet inspection."
fi

log_info "Validating Suricata configuration (suricata -T)..."
if suricata -T -c "${SURICATA_CONF_DIR}/suricata.yaml" -l "${SURICATA_LOG_DIR}"; then
    log_ok "Suricata configuration test passed!"
else
    log_err "Suricata configuration test failed. Inspect ${SURICATA_CONF_DIR}/suricata.yaml."
    exit 1
fi

# Stop default background service so manage_ids.sh controls IDS vs IPS cleanly
systemctl stop suricata 2>/dev/null || true

# Make all repo shell scripts executable
chmod +x "${PROJECT_ROOT}"/scripts/*.sh

log_ok "Setup complete!"
echo ""
echo "Next steps:"
echo "  1. Start Suricata in IDS mode:   sudo ./scripts/manage_ids.sh start --mode ids --interface ${INTERFACE}"
echo "  2. Open live terminal dashboard: .venv/bin/python ./scripts/dashboard.py"
echo "  3. Run safe lab simulations:     sudo ./scripts/simulate_attacks.sh --target 127.0.0.1 --scenario all"
echo "  4. Compare Signature vs Anomaly: .venv/bin/python ./scripts/compare_detectors.py"

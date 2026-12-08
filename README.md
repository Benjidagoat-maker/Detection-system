# Linux IDS/IPS Detection System (Suricata + Anomaly ML)

A production-style, modular **Linux Intrusion Detection and Prevention System (IDS/IPS)** combining **Suricata** signature-based inspection (with **Snort** parity rules/configs), a **Python Isolation Forest + Z-score anomaly detector**, **controlled lab attack simulations**, **real-time Rich terminal & web dashboards**, and an **encrypted vs. plaintext traffic performance benchmark**.

> **Authorized Lab Use Only**: All attack simulation scripts (`scripts/simulate_attacks.sh`, `scripts/traffic_generator.py`) are built strictly for isolated labs, VMs, or `127.0.0.1` loopback validation. Never scan or flood networks without explicit written authorization.

---

## Core Capabilities

1. **Automated IDS/IPS Setup & Safe Mode Switching (`Suricata` primary, `Snort` parity)**
   - `scripts/setup_ids.sh`: Automates Ubuntu/Debian installation, Python `.venv` provisioning, NIC offload tuning, template rendering, and `suricata -T` validation.
   - `scripts/manage_ids.sh`: Starts/stops Suricata in **Passive IDS** (`AF_PACKET`) or **Inline IPS** (`NFQUEUE`) mode with SSH port-22 exemptions and `--queue-bypass` fail-open safety.
   - Snort 3 config template (`config/snort/snort.lua.tmpl`), local parity rules (`rules/snort-local.rules`), and translation notes (`docs/snort_notes.md`).

2. **Custom Detection Rules & Safe Attack Simulations**
   - `rules/custom-ids.rules` & `rules/custom-ips.rules` (SIDs `9000101`–`9000308`):
     - **Nmap Scans**: SYN stealth (`-sS`), FIN (`-sF`), XMAS (`-sX`), NULL (`-sN`), ACK probe (`-sA`), UDP scan (`-sU`), ICMP Port Unreachable bursts, NSE/service discovery (`-A`/`-sV`), and rapid sweeps.
     - **DoS / Floods**: TCP SYN flood, UDP flood, ICMP Echo flood, HTTP GET flood.
     - **Suspicious Behavior**: Outbound reverse-shell ports (`4444`, `5555`, `1337`, `31337`, `9001`), `/bin/sh` & `/bin/bash` cleartext payloads, Telnet connections, oversized ICMP tunneling payloads, TCP RST storms, SSH brute-force attempts, and automated web scanner User-Agents (`Nikto`, `sqlmap`, `Gobuster`).
   - `scripts/simulate_attacks.sh`: Runs controlled scenarios with safety IP checks and records ground-truth timestamps to `logs/sim_events.jsonl`.

3. **Signature vs. Anomaly Detection Comparison**
   - `scripts/anomaly_detector.py`: Extracts 10 per-source sliding-window features (`pps`, `bps`, `unique_dst_ports`, `syn_ratio`, `fin_xmas_null_ratio`, `rst_ratio`, `udp_ratio`, `icmp_ratio`, `dst_port_entropy`, `mean_pkt_size`) and runs **Isolation Forest** + **Z-score attribution**.
   - `scripts/compare_detectors.py`: Compares Suricata (`eve.json`) vs. Anomaly Detector (`logs/anomaly_alerts.jsonl`) against simulation ground truth (`logs/sim_events.jsonl`) for detection coverage, latency, and false positives.

4. **Real-Time Traffic & Alert Visualization**
   - `scripts/dashboard.py`: Live `rich` terminal dashboard showing engine CPU/RAM, kernel packet drops, top talkers, port scan alerts, DoS PPS/Z-score sparklines, and a unified Signature vs. Anomaly feed.
   - `scripts/web_dashboard.py`: Lightweight local web monitor at `http://127.0.0.1:8080`.

5. **Encrypted vs. Plaintext Performance Benchmark**
   - `scripts/benchmark_encrypted.sh` + `scripts/benchmark_report.py`: Benchmarks Plaintext HTTP vs. TLS/HTTPS (plus optional `iperf3` & `tcpreplay`), capturing throughput, p50/p95/p99 latency, Suricata CPU/RSS, kernel drops, and L7 payload inspection visibility.

---

## Repository Structure

```text
Detection-system/
├── config/
│   ├── snort/snort.lua.tmpl          # Snort 3 config template
│   └── suricata/
│       ├── suricata.yaml.tmpl        # Suricata 6/7 template (AF_PACKET + NFQUEUE + eve.json)
│       └── threshold.config          # Rate-limiting & false-positive tuning
├── docs/
│   ├── architecture.md               # System design, IPS safety, ML feature engineering
│   ├── comparison_findings.md        # Signature vs. Anomaly & TLS benchmark methodology
│   └── snort_notes.md                # Snort setup & Suricata->Snort rule translation guide
├── rules/
│   ├── custom-ids.rules              # Custom passive IDS alert rules (SIDs 9000101-9000308)
│   ├── custom-ips.rules              # Inline IPS drop/alert rules
│   └── snort-local.rules             # Snort-compatible parity rules
├── scripts/
│   ├── lib/common.sh                 # Shared bash logging, root/interface/dependency checks
│   ├── setup_ids.sh                  # Ubuntu/Debian automated installer & config deployer
│   ├── manage_ids.sh                 # IDS (AF_PACKET) / IPS (NFQUEUE) lifecycle manager
│   ├── simulate_attacks.sh           # Safe lab attack simulation runner
│   ├── traffic_generator.py          # Controlled HTTP/TCP/UDP/ICMP/raw-flag generator
│   ├── anomaly_detector.py           # Feature extractor + IsolationForest anomaly detector
│   ├── compare_detectors.py          # Signature vs. Anomaly evaluator & report generator
│   ├── dashboard.py                  # Live Rich TUI SOC dashboard
│   ├── web_dashboard.py              # Lightweight stdlib local web monitor (:8080)
│   ├── benchmark_encrypted.sh        # Plaintext vs. TLS performance benchmark runner
│   └── benchmark_report.py           # Benchmark workload driver & Markdown/JSON reporter
├── tests/
│   └── test_ids_pipeline.py          # Unit tests for rules, parser, ML detector & comparison
├── logs/                             # Runtime JSONL logs (gitignored)
├── models/                           # Saved IsolationForest baseline models (gitignored)
├── reports/                          # Generated comparison & benchmark reports (gitignored)
├── Makefile
├── requirements.txt
├── .gitattributes                    # Enforces LF line endings across Windows -> Linux
└── .gitignore
```

---

## Step 1: Git Workflow on Windows (Push to GitHub)

Run these exact commands in **PowerShell** inside `d:\project sec`:

```powershell
cd "d:\project sec"

# 1. Initialize repository on 'main' and enforce LF checkout safety
git init -b main
git config core.autocrlf false

# 2. Connect to your GitHub remote
git remote add origin https://github.com/Benjidagoat-maker/Detection-system.git

# 3. Stage all files, verify status, commit, and push
git add .
git status
git commit -m "feat: complete Linux Suricata IDS/IPS, anomaly detector, dashboard, and TLS benchmark"
git push -u origin main
```

For subsequent updates on Windows:
```powershell
git add .
git commit -m "chore: update rules and scripts"
git push
```

---

## Step 2: Execution Workflow on Linux (Ubuntu / Debian)

### 2.1 Clone or Pull from GitHub
```bash
# First time:
git clone https://github.com/Benjidagoat-maker/Detection-system.git
cd Detection-system

# Or to update an existing clone:
cd Detection-system
git pull origin main

# Ensure scripts are executable
chmod +x scripts/*.sh
```

### 2.2 Automated Setup
```bash
# Auto-detect default interface, install Suricata/nmap/iperf3/Python deps, deploy & validate rules:
sudo ./scripts/setup_ids.sh

# Optional: also install Emerging Threats Open rules and Snort template:
sudo ./scripts/setup_ids.sh --with-et-rules --with-snort
```

### 2.3 Start IDS or IPS Mode
```bash
# Start in Passive IDS mode (AF_PACKET on default interface + loopback):
sudo ./scripts/manage_ids.sh start --mode ids

# Check engine status & recent alerts:
sudo ./scripts/manage_ids.sh status

# (Optional) Switch to Inline IPS blocking mode (SSH-safe NFQUEUE):
sudo ./scripts/manage_ids.sh restart --mode ips --include-lo
```

### 2.4 Train & Run the Anomaly Detector
Open **Terminal 1** (calibrates a 15s baseline, or auto-bootstraps if omitted, then monitors live):
```bash
# Train baseline on loopback (or your interface, e.g. -i eth0) and immediately start detecting:
sudo .venv/bin/python ./scripts/anomaly_detector.py --interface lo --train --train-seconds 15 --detect
```

### 2.5 Launch Live Traffic & Alert Dashboard
Open **Terminal 2**:
```bash
# Live Rich terminal dashboard:
.venv/bin/python ./scripts/dashboard.py

# Or launch the lightweight local web monitor at http://127.0.0.1:8080:
.venv/bin/python ./scripts/web_dashboard.py --port 8080
```

### 2.6 Run Safe Lab Attack Simulations
Open **Terminal 3** (targets `127.0.0.1` safely; add `-y` to skip prompt):
```bash
# Run full lab scenario suite (benign baseline, SYN/FIN/XMAS/NULL/UDP/Aggressive scans, floods, suspicious payloads):
sudo ./scripts/simulate_attacks.sh --target 127.0.0.1 --scenario all

# Or run a single scenario:
sudo ./scripts/simulate_attacks.sh --target 127.0.0.1 --scenario fin-xmas-null -y
```

### 2.7 Compare Signature vs. Anomaly Detection
```bash
.venv/bin/python ./scripts/compare_detectors.py
# Reports saved to reports/comparison_<timestamp>.md and .json
```

### 2.8 Run Plaintext vs. Encrypted (TLS/HTTPS) Benchmark
```bash
sudo ./scripts/benchmark_encrypted.sh --interface lo --duration 10 --concurrency 8
# Reports saved to reports/encrypted_benchmark_<timestamp>.md and .json
```

### 2.9 Stop Services & Clean Up
```bash
sudo ./scripts/manage_ids.sh stop
```

---

## Running Unit Tests (Windows or Linux)

```bash
python3 -m unittest discover -s tests -v
```

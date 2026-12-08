# Signature vs. Anomaly Detection & Encrypted Traffic Findings

This document outlines the evaluation methodology and expected trade-offs verified by `scripts/compare_detectors.py` and `scripts/benchmark_encrypted.sh`. After running your lab experiments on Linux, generated timestamped reports are saved in `reports/`.

---

## 1. Signature-Based (Suricata) vs. Anomaly-Based (Isolation Forest) Comparison

| Dimension | Suricata (Signature IDS/IPS) | Python Isolation Forest + Z-Score (Anomaly) |
|---|---|---|
| **Detection Mechanism** | Exact packet/stream flags, byte patterns, sticky HTTP/TLS buffers, thresholds | Unsupervised outlier scoring on 10 per-source flow/rate/entropy features |
| **Zero-Day / Unknown Vectors** | Misses novel variants without matching rules | Detects unusual bursts, high port entropy, or abnormal flag ratios automatically |
| **Precision & Explainability** | High precision with exact SID & attack name (`SID 9000103` XMAS Scan) | Explains statistical drivers (`dst_port_entropy z=+8.4`) without tool attribution |
| **Threshold Evasion** | Vulnerable if attacker slows slightly below static `threshold` count/seconds | Sensitive to shifts across combined features even below single-rule limits |
| **False Positive Risk** | Low once `threshold.config` is tuned | Moderate on bursty benign traffic if baseline training is too short |
| **Detection Speed** | Immediate per-packet / per-threshold-hit (milliseconds) | Bounded by aggregation window duration (default `2.0s`) |

### Observed Complementarity in Lab Scenarios
- **Suricata excels at**: Low-volume L7 signatures (`Nmap Scripting Engine` User-Agent, `Nikto`/`sqlmap`, `/bin/sh` payload, outbound port `4444` single-packet alert) and immediate malformed flag identification (`XMAS`, `NULL`, `FIN`).
- **Anomaly Detector excels at**: Detecting behavioral spikes (high-entropy port sweeps, sudden PPS/BPS floods, ICMP surges, RST storms) without needing pre-authored signatures for each protocol or port.

---

## 2. Encrypted Traffic (TLS/HTTPS) Performance & Visibility Analysis

When running `sudo ./scripts/benchmark_encrypted.sh`, the benchmark compares identical workloads over **Plaintext HTTP** and **Encrypted TLS/HTTPS**:

1. **Throughput & Latency Overhead**:
   - TLS introduces handshake round-trips and symmetric encryption overhead, reducing requests/second (`req/s`) and increasing mean and `p95`/`p99` client latency.
2. **IDS CPU & Memory Behavior**:
   - On plaintext HTTP, Suricata executes full HTTP parsing (`libhtp`) and multi-pattern L7 content inspection.
   - On TLS, Suricata inspects the TLS handshake (SNI, ALPN, certificate fields, JA3 fingerprint) and then marks the encrypted session as `bypass`/stream-tracked without inspecting encrypted application bytes—shifting resource usage toward flow-table state rather than L7 regex/MPM matching.
3. **The Encryption Blind Spot**:
   - The benchmark injects an identical `Nmap Scripting Engine` HTTP `User-Agent` into both phases:
     - **Plaintext HTTP**: Suricata triggers `SID 9000108` within milliseconds.
     - **TLS/HTTPS**: Suricata **cannot see** the encrypted `User-Agent` header unless TLS interception (MITM proxy / SSLKEYLOG) is deployed.
   - **Mitigation**: Pairing Suricata TLS metadata (`ja3`, `sni`) with flow/rate anomaly detection preserves visibility into scanning, C2 beaconing, and volumetric anomalies even when payloads are encrypted.

---

## 3. Recording Your Lab Run Outputs

After running the suite on Linux:
```bash
.venv/bin/python ./scripts/compare_detectors.py
sudo ./scripts/benchmark_encrypted.sh --interface lo --duration 10
```
Inspect the generated Markdown & JSON reports under `reports/`:
- `reports/comparison_<timestamp>.md`
- `reports/encrypted_benchmark_<timestamp>.md`

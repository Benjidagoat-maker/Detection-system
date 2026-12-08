# System Architecture — Linux IDS/IPS Detection System

## 1. High-Level Pipeline

This project implements a dual-engine Network Intrusion Detection and Prevention System (NIDS/NIPS) on Linux, combining **signature-based deep packet inspection** (Suricata, with Snort rule parity) and **machine-learning / statistical anomaly detection** (Python `IsolationForest` + Z-score attribution).

```mermaid
flowchart LR
    NIC["Network Interface (AF_PACKET / lo) or NFQUEUE"] --> SURI["Suricata Engine (IDS / IPS)"]
    NIC --> ANOM["Python Anomaly Detector (AF_PACKET + IsolationForest)"]
    SURI -->|Alerts, Flows, TLS, HTTP, Stats| EVE["/var/log/suricata/eve.json"]
    ANOM -->|Anomaly Windows & Scores| ALOG["logs/anomaly_alerts.jsonl"]
    ANOM -->|Per-Window PPS/BPS/Z| MLOG["logs/anomaly_metrics.jsonl"]
    SIM["Lab Attack Simulator (nmap / traffic_generator.py)"] -->|Ground-Truth Markers| SLOG["logs/sim_events.jsonl"]
    EVE --> DASH["Rich TUI & Web Dashboards"]
    ALOG --> DASH
    MLOG --> DASH
    EVE --> CMP["compare_detectors.py"]
    ALOG --> CMP
    SLOG --> CMP
    CMP --> REP["reports/comparison_*.md"]
```

## 2. Passive IDS vs. Inline IPS Modes

### Passive IDS (`--mode ids`)
- Uses Linux `AF_PACKET` (`tpacket-v3`, zero-copy ring buffer) on both the primary NIC and loopback (`lo`).
- Traffic is copied passively without altering forwarding latency.
- `rules/custom-ids.rules` emits `alert` events to `eve.json`.

### Inline IPS (`--mode ips`)
- Uses Netfilter `NFQUEUE` (`--queue-num 0`) combined with `rules/custom-ips.rules` (`drop` actions on malformed scans, DoS floods, and reverse-shell payloads).
- **SSH-Safe & Fail-Open Guardrails**:
  1. TCP port 22 (`INPUT` / `OUTPUT`) is explicitly accepted *before* the `NFQUEUE` jump so operators never lose SSH access.
  2. `iptables` rules include `--queue-bypass` and `suricata.yaml` sets `nfq.fail-open: yes`, preventing traffic blackholes if Suricata stops unexpectedly.
  3. All IPS firewall rules are tagged with `--comment "detection-system-ips"` and cleanly removed by `./scripts/manage_ids.sh stop`.

## 3. Feature Engineering in the Anomaly Detector

Every sliding window (default `2.0s`) aggregates packets per source IP into a 10-dimensional feature vector:
1. `pps` — Packets per second
2. `bps` — Bytes per second
3. `unique_dst_ports` — Distinct destination ports contacted
4. `syn_ratio` — SYN-only fraction of TCP packets
5. `fin_xmas_null_ratio` — Malformed/stealth scan TCP flag ratio
6. `rst_ratio` — TCP RST failure burst ratio
7. `udp_ratio` — UDP packet share
8. `icmp_ratio` — ICMP packet share
9. `dst_port_entropy` — Shannon entropy $H = -\sum p_i \log_2 p_i$ across destination ports
10. `mean_pkt_size` — Average packet length

`StandardScaler` + `IsolationForest` score each window against a calibrated benign baseline, while per-feature Z-scores provide human-readable attribution (`port_scan_anomaly`, `malformed_tcp_scan`, `traffic_flood_anomaly`, `icmp_flood_anomaly`, `connection_burst_anomaly`).

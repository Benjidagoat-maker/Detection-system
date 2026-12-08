#!/usr/bin/env python3
"""
Lightweight Network Anomaly Detector (Flow/Packet Feature Extractor + Isolation Forest).

Complements Suricata's signature-based detection by learning a baseline of normal
traffic and flagging statistical & structural deviations (port entropy spikes,
packet/byte rate bursts, abnormal TCP flag ratios) without relying on static signatures.

Modes:
  --train   Capture baseline traffic for N seconds (or from PCAP) and save model
  --detect  Monitor live traffic (AF_PACKET / PCAP / eve.json) and emit JSONL alerts
"""

from __future__ import annotations

import argparse
import json
import math
import os
import pickle
import signal
import socket
import struct
import sys
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import numpy as np

try:
    from sklearn.ensemble import IsolationForest
    from sklearn.preprocessing import StandardScaler

    HAS_SKLEARN = True
except ImportError:
    HAS_SKLEARN = False

try:
    from rich.console import Console

    console = Console()
except ImportError:
    console = None

FEATURE_NAMES = [
    "pps",
    "bps",
    "unique_dst_ports",
    "syn_ratio",
    "fin_xmas_null_ratio",
    "rst_ratio",
    "udp_ratio",
    "icmp_ratio",
    "dst_port_entropy",
    "mean_pkt_size",
]

# Sensible minimum standard deviations to avoid divide-by-zero on quiet baselines
MIN_FEATURE_STDS = {
    "pps": 5.0,
    "bps": 2500.0,
    "unique_dst_ports": 2.0,
    "syn_ratio": 0.15,
    "fin_xmas_null_ratio": 0.02,
    "rst_ratio": 0.10,
    "udp_ratio": 0.15,
    "icmp_ratio": 0.05,
    "dst_port_entropy": 0.60,
    "mean_pkt_size": 80.0,
}


@dataclass
class PacketSummary:
    timestamp: float
    src_ip: str
    dst_ip: str
    proto: int  # 6=TCP, 17=UDP, 1=ICMP
    length: int
    src_port: int = 0
    dst_port: int = 0
    tcp_flags: int = 0


def shannon_entropy(counter: Counter[int]) -> float:
    """Compute Shannon entropy (bits) of destination port counts."""
    total = sum(counter.values())
    if total <= 1:
        return 0.0
    entropy = 0.0
    for count in counter.values():
        p = count / total
        if p > 0:
            entropy -= p * math.log2(p)
    return entropy


def parse_ipv4_packet(raw_frame: bytes, ts: Optional[float] = None) -> Optional[PacketSummary]:
    """Parse Ethernet + IPv4 + TCP/UDP/ICMP headers with zero external dependencies."""
    if len(raw_frame) < 34:
        return None
    eth_proto = struct.unpack("!H", raw_frame[12:14])[0]
    offset = 14
    if eth_proto == 0x8100:  # 802.1Q VLAN tag
        if len(raw_frame) < 38:
            return None
        eth_proto = struct.unpack("!H", raw_frame[16:18])[0]
        offset = 18
    if eth_proto != 0x0800:  # IPv4 only
        return None

    ip_start = offset
    ver_ihl = raw_frame[ip_start]
    if (ver_ihl >> 4) != 4:
        return None
    ihl = (ver_ihl & 0x0F) * 4
    if len(raw_frame) < ip_start + ihl:
        return None

    total_len = struct.unpack("!H", raw_frame[ip_start + 2 : ip_start + 4])[0]
    proto = raw_frame[ip_start + 9]
    src_ip = socket.inet_ntoa(raw_frame[ip_start + 12 : ip_start + 16])
    dst_ip = socket.inet_ntoa(raw_frame[ip_start + 16 : ip_start + 20])

    l4_start = ip_start + ihl
    src_port = 0
    dst_port = 0
    tcp_flags = 0

    if proto == 6 and len(raw_frame) >= l4_start + 14:  # TCP
        src_port, dst_port = struct.unpack("!HH", raw_frame[l4_start : l4_start + 4])
        tcp_flags = raw_frame[l4_start + 13] & 0x3F
    elif proto == 17 and len(raw_frame) >= l4_start + 4:  # UDP
        src_port, dst_port = struct.unpack("!HH", raw_frame[l4_start : l4_start + 4])

    return PacketSummary(
        timestamp=ts if ts is not None else time.time(),
        src_ip=src_ip,
        dst_ip=dst_ip,
        proto=proto,
        length=max(total_len, len(raw_frame) - ip_start),
        src_port=src_port,
        dst_port=dst_port,
        tcp_flags=tcp_flags,
    )


def extract_features_for_window(
    packets: List[PacketSummary], window_seconds: float
) -> Dict[str, Tuple[List[float], Dict[str, Any]]]:
    """
    Aggregate packet summaries by source IP and extract normalized feature vectors.
    Returns {src_ip: (feature_vector, metadata_dict)}.
    """
    by_src: Dict[str, List[PacketSummary]] = defaultdict(list)
    for pkt in packets:
        by_src[pkt.src_ip].append(pkt)

    results: Dict[str, Tuple[List[float], Dict[str, Any]]] = {}
    dur = max(window_seconds, 0.2)

    for src_ip, pkts in by_src.items():
        total_pkts = len(pkts)
        total_bytes = sum(p.length for p in pkts)
        tcp_pkts = [p for p in pkts if p.proto == 6]
        udp_pkts = [p for p in pkts if p.proto == 17]
        icmp_pkts = [p for p in pkts if p.proto == 1]

        tcp_n = max(len(tcp_pkts), 1)
        # TCP flags: FIN=0x01, SYN=0x02, RST=0x04, PSH=0x08, ACK=0x10, URG=0x20
        syn_only = sum(1 for p in tcp_pkts if (p.tcp_flags & 0x17) == 0x02)
        fin_only = sum(1 for p in tcp_pkts if (p.tcp_flags & 0x3F) == 0x01)
        xmas_pkt = sum(1 for p in tcp_pkts if (p.tcp_flags & 0x29) == 0x29 and (p.tcp_flags & 0x12) == 0)
        null_pkt = sum(1 for p in tcp_pkts if p.tcp_flags == 0)
        rst_pkt = sum(1 for p in tcp_pkts if (p.tcp_flags & 0x04) != 0)

        dst_ports = Counter(p.dst_port for p in pkts if p.dst_port > 0)
        dst_ips = Counter(p.dst_ip for p in pkts)

        vec = [
            total_pkts / dur,
            total_bytes / dur,
            float(len(dst_ports)),
            syn_only / tcp_n if tcp_pkts else 0.0,
            (fin_only + xmas_pkt + null_pkt) / tcp_n if tcp_pkts else 0.0,
            rst_pkt / tcp_n if tcp_pkts else 0.0,
            len(udp_pkts) / total_pkts,
            len(icmp_pkts) / total_pkts,
            shannon_entropy(dst_ports),
            total_bytes / total_pkts,
        ]
        meta = {
            "packet_count": total_pkts,
            "byte_count": total_bytes,
            "top_dst_ip": dst_ips.most_common(1)[0][0] if dst_ips else "",
            "top_dst_port": dst_ports.most_common(1)[0][0] if dst_ports else 0,
            "unique_dst_ports": len(dst_ports),
            "feature_map": dict(zip(FEATURE_NAMES, [round(v, 4) for v in vec])),
        }
        results[src_ip] = (vec, meta)

    return results


class HybridAnomalyModel:
    """Combines Isolation Forest (ML) with Z-score statistical attribution."""

    def __init__(self, contamination: float = 0.02, z_threshold: float = 3.5) -> None:
        self.contamination = contamination
        self.z_threshold = z_threshold
        self.means: np.ndarray = np.zeros(len(FEATURE_NAMES))
        self.stds: np.ndarray = np.array([MIN_FEATURE_STDS[f] for f in FEATURE_NAMES])
        self.scaler: Any = StandardScaler() if HAS_SKLEARN else None
        self.iforest: Any = (
            IsolationForest(
                n_estimators=150,
                contamination=contamination,
                random_state=42,
                n_jobs=1,
            )
            if HAS_SKLEARN
            else None
        )
        self.trained_samples: int = 0
        self.trained_at: str = ""

    @classmethod
    def default_bootstrap(cls) -> "HybridAnomalyModel":
        """Build a sensible synthetic normal-traffic baseline if no training run was captured."""
        rng = np.random.default_rng(42)
        n = 250
        samples = np.column_stack(
            [
                rng.normal(8.0, 4.0, n).clip(0.5, 30.0),      # pps
                rng.normal(4500.0, 2000.0, n).clip(200, 25000),  # bps
                rng.normal(2.0, 1.0, n).clip(1, 6),           # unique_dst_ports
                rng.normal(0.12, 0.08, n).clip(0.0, 0.4),     # syn_ratio
                np.zeros(n),                                  # fin_xmas_null_ratio
                rng.normal(0.03, 0.03, n).clip(0.0, 0.15),    # rst_ratio
                rng.normal(0.15, 0.10, n).clip(0.0, 0.6),     # udp_ratio
                rng.normal(0.02, 0.02, n).clip(0.0, 0.1),     # icmp_ratio
                rng.normal(0.45, 0.35, n).clip(0.0, 1.5),     # dst_port_entropy
                rng.normal(260.0, 90.0, n).clip(60.0, 1200.0),  # mean_pkt_size
            ]
        )
        model = cls()
        model.fit(samples)
        return model

    def fit(self, X: np.ndarray) -> None:
        if len(X) < 5:
            # Pad with synthetic jitter around observed samples so IsolationForest fits cleanly
            base = X if len(X) > 0 else np.zeros((1, len(FEATURE_NAMES)))
            rng = np.random.default_rng(42)
            padded = [base]
            for _ in range(max(1, 20 // len(base))):
                noise = rng.normal(0, 0.05, base.shape)
                padded.append(np.maximum(0.0, base + noise))
            X = np.vstack(padded)

        self.means = np.mean(X, axis=0)
        raw_stds = np.std(X, axis=0)
        min_stds = np.array([MIN_FEATURE_STDS[f] for f in FEATURE_NAMES])
        self.stds = np.maximum(raw_stds, min_stds)

        if HAS_SKLEARN and self.scaler is not None and self.iforest is not None:
            X_scaled = self.scaler.fit_transform(X)
            self.iforest.fit(X_scaled)

        self.trained_samples = int(len(X))
        self.trained_at = datetime.now(timezone.utc).isoformat()

    def score(self, vec: List[float]) -> Dict[str, Any]:
        arr = np.array(vec, dtype=float)
        z_scores = (arr - self.means) / self.stds
        z_map = {name: round(float(z), 2) for name, z in zip(FEATURE_NAMES, z_scores)}
        max_z = float(np.max(np.abs(z_scores)))

        if HAS_SKLEARN and self.scaler is not None and self.iforest is not None:
            scaled = self.scaler.transform(arr.reshape(1, -1))
            pred = int(self.iforest.predict(scaled)[0])  # -1 = anomaly, 1 = normal
            raw_score = float(self.iforest.decision_function(scaled)[0])  # lower => more anomalous
            is_ml_anomaly = pred == -1
        else:
            is_ml_anomaly = max_z >= self.z_threshold
            raw_score = round(0.2 - (max_z / 20.0), 4)

        # Guard against trivial 1-packet noise unless malformed TCP flags are present
        pps_val = vec[0]
        malformed_ratio = vec[4]
        stat_anomaly = max_z >= self.z_threshold
        is_anomaly = (is_ml_anomaly and (max_z >= 2.2 or malformed_ratio > 0.0)) or (stat_anomaly and pps_val >= 5.0)
        if pps_val < 2.0 and malformed_ratio == 0.0 and vec[2] < 4:
            is_anomaly = False

        classification = self._classify_anomaly(vec, z_map)
        top_drivers = sorted(
            ((k, v) for k, v in z_map.items() if abs(v) >= 2.0),
            key=lambda kv: abs(kv[1]),
            reverse=True,
        )[:4]

        return {
            "is_anomaly": bool(is_anomaly),
            "iforest_score": round(raw_score, 4),
            "max_z_score": round(max_z, 2),
            "classification": classification,
            "top_drivers": [{"feature": k, "z_score": v} for k, v in top_drivers],
            "z_scores": z_map,
        }

    @staticmethod
    def _classify_anomaly(vec: List[float], z_map: Dict[str, float]) -> str:
        if vec[4] > 0.05:
            return "malformed_tcp_scan"
        if vec[2] >= 8 or z_map.get("dst_port_entropy", 0.0) >= 3.0 or z_map.get("unique_dst_ports", 0.0) >= 3.5:
            return "port_scan_anomaly"
        if z_map.get("icmp_ratio", 0.0) >= 3.5 and vec[0] >= 15:
            return "icmp_flood_anomaly"
        if vec[0] >= 40 or z_map.get("pps", 0.0) >= 4.0 or z_map.get("bps", 0.0) >= 4.0:
            return "traffic_flood_anomaly"
        if z_map.get("rst_ratio", 0.0) >= 3.0 or z_map.get("syn_ratio", 0.0) >= 3.0:
            return "connection_burst_anomaly"
        return "statistical_outlier"

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("wb") as fh:
            pickle.dump(self, fh)

    @classmethod
    def load(cls, path: Path) -> "HybridAnomalyModel":
        with path.open("rb") as fh:
            return pickle.load(fh)


def read_pcap_packets(pcap_path: Path) -> List[PacketSummary]:
    """Read standard libpcap (.pcap) file without requiring tcpdump/scapy."""
    packets: List[PacketSummary] = []
    with pcap_path.open("rb") as fh:
        global_hdr = fh.read(24)
        if len(global_hdr) < 24:
            return packets
        magic = struct.unpack("<I", global_hdr[:4])[0]
        if magic == 0xA1B2C3D4:
            endian = "<"
        elif magic == 0xD4C3B2A1:
            endian = ">"
        else:
            raise ValueError(f"Unsupported PCAP magic header in {pcap_path} (expected classic libpcap).")

        while True:
            pkt_hdr = fh.read(16)
            if len(pkt_hdr) < 16:
                break
            ts_sec, ts_usec, incl_len, _ = struct.unpack(f"{endian}IIII", pkt_hdr)
            raw = fh.read(incl_len)
            if len(raw) < incl_len:
                break
            summary = parse_ipv4_packet(raw, ts=ts_sec + ts_usec / 1_000_000.0)
            if summary is not None:
                packets.append(summary)
    return packets


def iter_live_af_packet(interface: str, stop_flag: List[bool]) -> Iterable[PacketSummary]:
    """Yield PacketSummary objects from a Linux AF_PACKET raw socket."""
    if not hasattr(socket, "AF_PACKET"):
        raise RuntimeError("AF_PACKET raw sockets are only supported on Linux.")

    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    try:
        if interface and interface != "any":
            sock.bind((interface, 0))
        sock.settimeout(0.5)
        while not stop_flag[0]:
            try:
                raw, _ = sock.recvfrom(65535)
                pkt = parse_ipv4_packet(raw)
                if pkt is not None:
                    yield pkt
            except socket.timeout:
                continue
    finally:
        sock.close()


def collect_window_vectors_from_pcap(pcap_path: Path, window_sec: float) -> List[Tuple[float, str, List[float], Dict[str, Any]]]:
    """Slice PCAP packets into tumbling windows and extract feature vectors."""
    packets = read_pcap_packets(pcap_path)
    if not packets:
        return []
    packets.sort(key=lambda p: p.timestamp)
    output: List[Tuple[float, str, List[float], Dict[str, Any]]] = []
    win_start = packets[0].timestamp
    bucket: List[PacketSummary] = []

    for pkt in packets:
        if pkt.timestamp - win_start >= window_sec:
            for src_ip, (vec, meta) in extract_features_for_window(bucket, window_sec).items():
                output.append((win_start, src_ip, vec, meta))
            bucket = []
            win_start = pkt.timestamp
        bucket.append(pkt)

    if bucket:
        for src_ip, (vec, meta) in extract_features_for_window(bucket, window_sec).items():
            output.append((win_start, src_ip, vec, meta))
    return output


def emit_jsonl(path: Path, record: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="ML/Statistical Network Anomaly Detector")
    parser.add_argument("-i", "--interface", default="lo", help="Linux interface to capture (default: lo)")
    parser.add_argument("--pcap", type=Path, help="Analyze an offline .pcap file instead of live interface")
    parser.add_argument("--window", type=float, default=2.0, help="Feature aggregation window in seconds (default: 2.0)")
    parser.add_argument("--train", action="store_true", help="Train baseline model and save to --model")
    parser.add_argument("--train-seconds", type=int, default=15, help="Live baseline training duration in seconds")
    parser.add_argument("--detect", action="store_true", help="Run anomaly detection mode")
    parser.add_argument("--model", type=Path, default=repo_root / "models" / "anomaly_baseline.pkl")
    parser.add_argument("--alerts-log", type=Path, default=repo_root / "logs" / "anomaly_alerts.jsonl")
    parser.add_argument("--metrics-log", type=Path, default=repo_root / "logs" / "anomaly_metrics.jsonl")
    parser.add_argument("--contamination", type=float, default=0.02, help="IsolationForest expected outlier fraction")
    parser.add_argument("--z-threshold", type=float, default=3.5, help="Statistical Z-score threshold")
    parser.add_argument("--auto-bootstrap", action="store_true", help="Create default baseline model if none exists")
    args = parser.parse_args()

    if not args.train and not args.detect:
        args.detect = True

    stop_flag = [False]

    def _handle_sig(signum: int, frame: Any) -> None:
        stop_flag[0] = True

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)

    if args.train:
        vectors: List[List[float]] = []
        if args.pcap:
            print(f"[anomaly] Training baseline from PCAP: {args.pcap}")
            for _, _, vec, _ in collect_window_vectors_from_pcap(args.pcap, args.window):
                vectors.append(vec)
        else:
            print(f"[anomaly] Capturing benign baseline on '{args.interface}' for {args.train_seconds}s...")
            end_t = time.time() + args.train_seconds
            win_start = time.time()
            bucket: List[PacketSummary] = []
            for pkt in iter_live_af_packet(args.interface, stop_flag):
                bucket.append(pkt)
                now = time.time()
                if now - win_start >= args.window:
                    for _, (vec, _) in extract_features_for_window(bucket, args.window).items():
                        vectors.append(vec)
                    bucket = []
                    win_start = now
                if now >= end_t or stop_flag[0]:
                    break
            if bucket:
                for _, (vec, _) in extract_features_for_window(bucket, args.window).items():
                    vectors.append(vec)

        model = HybridAnomalyModel(contamination=args.contamination, z_threshold=args.z_threshold)
        if vectors:
            model.fit(np.array(vectors))
        else:
            print("[anomaly] No packets captured during training window; bootstrapping default baseline.")
            model = HybridAnomalyModel.default_bootstrap()
        model.save(args.model)
        print(f"[anomaly] Saved baseline model ({model.trained_samples} windows, sklearn={HAS_SKLEARN}) -> {args.model}")
        if not args.detect:
            return 0

    # Load or bootstrap model
    if args.model.exists():
        model = HybridAnomalyModel.load(args.model)
    else:
        if args.auto_bootstrap or not args.train:
            model = HybridAnomalyModel.default_bootstrap()
            model.save(args.model)
            print(f"[anomaly] Bootstrapped default baseline model -> {args.model}")
        else:
            print(f"[anomaly] Error: Model not found at {args.model}. Run with --train first.", file=sys.stderr)
            return 1

    def evaluate_window(ts_epoch: float, src_ip: str, vec: List[float], meta: Dict[str, Any]) -> None:
        res = model.score(vec)
        ts_iso = datetime.fromtimestamp(ts_epoch, tz=timezone.utc).isoformat()
        metric_rec = {
            "timestamp": ts_iso,
            "epoch": round(ts_epoch, 3),
            "src_ip": src_ip,
            "dst_ip": meta["top_dst_ip"],
            "pps": round(vec[0], 2),
            "bps": round(vec[1], 2),
            "unique_dst_ports": meta["unique_dst_ports"],
            "iforest_score": res["iforest_score"],
            "max_z_score": res["max_z_score"],
            "is_anomaly": res["is_anomaly"],
        }
        emit_jsonl(args.metrics_log, metric_rec)

        if res["is_anomaly"]:
            alert_rec = {
                "timestamp": ts_iso,
                "epoch": round(ts_epoch, 3),
                "detector": "anomaly_isolation_forest" if HAS_SKLEARN else "anomaly_zscore",
                "src_ip": src_ip,
                "dest_ip": meta["top_dst_ip"],
                "dest_port": meta["top_dst_port"],
                "classification": res["classification"],
                "iforest_score": res["iforest_score"],
                "max_z_score": res["max_z_score"],
                "top_drivers": res["top_drivers"],
                "features": meta["feature_map"],
            }
            emit_jsonl(args.alerts_log, alert_rec)
            drivers_str = ", ".join(f"{d['feature']}(z={d['z_score']})" for d in res["top_drivers"])
            msg = (
                f"[ANOMALY] {ts_iso} | {src_ip} -> {meta['top_dst_ip']} | "
                f"{res['classification']} | score={res['iforest_score']} z={res['max_z_score']} | {drivers_str}"
            )
            if console:
                console.print(f"[bold magenta]{msg}[/bold magenta]")
            else:
                print(msg, flush=True)

    if args.pcap:
        print(f"[anomaly] Detecting anomalies in PCAP: {args.pcap}")
        for ts_epoch, src_ip, vec, meta in collect_window_vectors_from_pcap(args.pcap, args.window):
            evaluate_window(ts_epoch, src_ip, vec, meta)
        return 0

    print(
        f"[anomaly] Monitoring '{args.interface}' (window={args.window}s, sklearn={HAS_SKLEARN}) -> {args.alerts_log}"
    )
    win_start = time.time()
    bucket: List[PacketSummary] = []
    for pkt in iter_live_af_packet(args.interface, stop_flag):
        bucket.append(pkt)
        now = time.time()
        if now - win_start >= args.window:
            for src_ip, (vec, meta) in extract_features_for_window(bucket, args.window).items():
                evaluate_window(now, src_ip, vec, meta)
            bucket = []
            win_start = now

    print("[anomaly] Stopped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

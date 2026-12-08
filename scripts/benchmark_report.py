#!/usr/bin/env python3
"""
Encrypted vs. Plaintext Traffic Benchmark Engine & Report Generator.

Provides:
  1. Local HTTP & HTTPS (TLS) benchmark server + concurrent workload driver
  2. Live Suricata CPU, RSS memory, and eve.json kernel packet/drop sampling
  3. L7 signature visibility probe (same Nmap User-Agent over plain HTTP vs TLS)
  4. Rich summary table + Markdown/JSON report output in reports/
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import socket
import ssl
import statistics
import threading
import time
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    import psutil
except ImportError:
    psutil = None

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table

    HAS_RICH = True
except ImportError:
    HAS_RICH = False


PAYLOAD_BYTES = b"A" * 16384  # 16 KB response payload per request


class BenchHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(PAYLOAD_BYTES)))
        self.end_headers()
        self.wfile.write(PAYLOAD_BYTES)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def read_latest_suricata_stats(eve_path: Path) -> Tuple[int, int, int]:
    """Return (kernel_packets, kernel_drops, alert_count) from eve.json."""
    pkts = 0
    drops = 0
    alerts = 0
    if not eve_path.exists():
        return pkts, drops, alerts
    with eve_path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if '"event_type":"stats"' in line or '"event_type": "stats"' in line:
                try:
                    rec = json.loads(line)
                    cap = rec.get("stats", {}).get("capture", {})
                    if cap:
                        pkts = int(cap.get("kernel_packets", pkts))
                        drops = int(cap.get("kernel_drops", drops))
                except Exception:
                    pass
            elif '"event_type":"alert"' in line or '"event_type": "alert"' in line:
                alerts += 1
    return pkts, drops, alerts


def sample_suricata_resources(
    pid: Optional[int], stop_event: threading.Event, samples: List[Tuple[float, float]]
) -> None:
    """Sample (cpu_percent, rss_mb) for Suricata process every 0.5s."""
    if not pid or not psutil or not psutil.pid_exists(pid):
        return
    try:
        proc = psutil.Process(pid)
        proc.cpu_percent(interval=None)
        while not stop_event.is_set():
            time.sleep(0.5)
            try:
                cpu = proc.cpu_percent(interval=None)
                rss_mb = proc.memory_info().rss / (1024.0 * 1024.0)
                samples.append((cpu, rss_mb))
            except psutil.NoSuchProcess:
                break
    except Exception:
        return


def run_http_workload(
    url: str, duration: int, concurrency: int, ssl_ctx: Optional[ssl.SSLContext]
) -> Dict[str, Any]:
    """Execute concurrent HTTP or HTTPS GET requests for `duration` seconds."""
    end_t = time.time() + duration
    latencies_ms: List[float] = []
    bytes_rx = 0
    errors = 0
    lock = threading.Lock()

    def worker() -> None:
        nonlocal bytes_rx, errors
        local_lats: List[float] = []
        local_bytes = 0
        local_errs = 0
        while time.time() < end_t:
            t0 = time.perf_counter()
            req = urllib.request.Request(url, headers={"User-Agent": "BenchClient/1.0"})
            try:
                with urllib.request.urlopen(req, timeout=3.0, context=ssl_ctx) as resp:
                    data = resp.read()
                    local_bytes += len(data)
                local_lats.append((time.perf_counter() - t0) * 1000.0)
            except Exception:
                local_errs += 1
        with lock:
            latencies_ms.extend(local_lats)
            bytes_rx += local_bytes
            errors += local_errs

    t_start = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
        futures = [pool.submit(worker) for _ in range(concurrency)]
        for f in futures:
            f.result()
    elapsed = max(time.perf_counter() - t_start, 0.001)

    latencies_ms.sort()
    n = len(latencies_ms)
    p50 = latencies_ms[int(0.50 * n)] if n else 0.0
    p95 = latencies_ms[min(n - 1, int(0.95 * n))] if n else 0.0
    p99 = latencies_ms[min(n - 1, int(0.99 * n))] if n else 0.0
    mean_lat = statistics.mean(latencies_ms) if n else 0.0

    return {
        "requests_ok": n,
        "requests_err": errors,
        "duration_s": round(elapsed, 2),
        "rps": round(n / elapsed, 1),
        "throughput_mbps": round((bytes_rx * 8.0) / (elapsed * 1_000_000.0), 2),
        "latency_mean_ms": round(mean_lat, 2),
        "latency_p50_ms": round(p50, 2),
        "latency_p95_ms": round(p95, 2),
        "latency_p99_ms": round(p99, 2),
    }


def probe_l7_detection(url: str, ssl_ctx: Optional[ssl.SSLContext], eve_path: Path) -> Dict[str, Any]:
    """Send identical Nmap NSE User-Agent payload over plain vs TLS and measure alert latency."""
    _, _, alerts_before = read_latest_suricata_stats(eve_path)
    t_send = time.time()
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Mozilla/5.0 (compatible; Nmap Scripting Engine)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=3.0, context=ssl_ctx) as resp:
            resp.read()
    except Exception:
        pass

    # Wait briefly for Suricata to flush eve.json
    detected = False
    detect_latency_ms: Optional[float] = None
    deadline = time.time() + 2.5
    while time.time() < deadline:
        _, _, alerts_now = read_latest_suricata_stats(eve_path)
        if alerts_now > alerts_before:
            detected = True
            detect_latency_ms = round((time.time() - t_send) * 1000.0, 1)
            break
        time.sleep(0.1)

    return {
        "l7_signature_detected": detected,
        "l7_alert_latency_ms": detect_latency_ms,
    }


def run_phase(
    name: str,
    port: int,
    duration: int,
    concurrency: int,
    cert_file: Optional[Path],
    key_file: Optional[Path],
    suricata_pid: Optional[int],
    eve_path: Path,
) -> Dict[str, Any]:
    server = ThreadingHTTPServer(("127.0.0.1", port), BenchHandler)
    ssl_ctx: Optional[ssl.SSLContext] = None
    scheme = "http"

    if cert_file and key_file:
        scheme = "https"
        srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
        server.socket = srv_ctx.wrap_socket(server.socket, server_side=True)

        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE

    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    url = f"{scheme}://127.0.0.1:{port}/bench"
    pkts_before, drops_before, alerts_before = read_latest_suricata_stats(eve_path)

    samples: List[Tuple[float, float]] = []
    stop_ev = threading.Event()
    sampler = threading.Thread(
        target=sample_suricata_resources, args=(suricata_pid, stop_ev, samples), daemon=True
    )
    sampler.start()

    try:
        workload = run_http_workload(url, duration, concurrency, ssl_ctx)
        probe = probe_l7_detection(url, ssl_ctx, eve_path)
    finally:
        stop_ev.set()
        sampler.join(timeout=2.0)
        server.shutdown()
        server.server_close()

    # Allow final Suricata stats interval (2s) to flush
    time.sleep(2.2)
    pkts_after, drops_after, alerts_after = read_latest_suricata_stats(eve_path)

    delta_pkts = max(0, pkts_after - pkts_before)
    delta_drops = max(0, drops_after - drops_before)
    drop_rate = round((delta_drops / delta_pkts) * 100.0, 3) if delta_pkts > 0 else 0.0

    avg_cpu = round(statistics.mean(s[0] for s in samples), 2) if samples else 0.0
    peak_cpu = round(max(s[0] for s in samples), 2) if samples else 0.0
    avg_mem = round(statistics.mean(s[1] for s in samples), 2) if samples else 0.0

    return {
        "phase": name,
        "scheme": scheme.upper(),
        **workload,
        **probe,
        "suricata_avg_cpu_pct": avg_cpu,
        "suricata_peak_cpu_pct": peak_cpu,
        "suricata_avg_rss_mb": avg_mem,
        "capture_packets_delta": delta_pkts,
        "capture_drops_delta": delta_drops,
        "packet_drop_rate_pct": drop_rate,
        "alerts_delta": max(0, alerts_after - alerts_before),
    }


def render_markdown(plain: Dict[str, Any], tls: Dict[str, Any], extra_iperf: Optional[Dict[str, Any]]) -> str:
    lines = [
        "# Encrypted vs. Plaintext Traffic IDS Performance Benchmark",
        "",
        f"Generated at: `{datetime.now(timezone.utc).isoformat()}`",
        "",
        "## Plaintext HTTP vs. Encrypted TLS/HTTPS Comparison",
        "",
        "| Metric | Plaintext HTTP | Encrypted TLS/HTTPS | Delta / Observation |",
        "|---|---:|---:|---|",
        f"| Throughput (Mbps) | {plain['throughput_mbps']} | {tls['throughput_mbps']} | TLS crypto + handshake overhead |",
        f"| Request Rate (req/s) | {plain['rps']} | {tls['rps']} | TLS handshake cost per session |",
        f"| Mean Latency (ms) | {plain['latency_mean_ms']} | {tls['latency_mean_ms']} | +{round(tls['latency_mean_ms'] - plain['latency_mean_ms'], 2)} ms |",
        f"| p95 / p99 Latency (ms) | {plain['latency_p95_ms']} / {plain['latency_p99_ms']} | {tls['latency_p95_ms']} / {tls['latency_p99_ms']} | Tail latency impact |",
        f"| Suricata Avg CPU (%) | {plain['suricata_avg_cpu_pct']} | {tls['suricata_avg_cpu_pct']} | Lower L7 pattern scanning on TLS |",
        f"| Suricata Peak CPU (%) | {plain['suricata_peak_cpu_pct']} | {tls['suricata_peak_cpu_pct']} | - |",
        f"| Suricata Avg RSS (MB) | {plain['suricata_avg_rss_mb']} | {tls['suricata_avg_rss_mb']} | Flow + TLS metadata state |",
        f"| Kernel Packet Drops (%) | {plain['packet_drop_rate_pct']}% ({plain['capture_drops_delta']}/{plain['capture_packets_delta']}) | {tls['packet_drop_rate_pct']}% ({tls['capture_drops_delta']}/{tls['capture_packets_delta']}) | AF_PACKET ring pressure |",
        f"| L7 HTTP Rule Visibility (SID 9000108) | {'DETECTED' if plain['l7_signature_detected'] else 'NOT SEEN'} ({plain['l7_alert_latency_ms']} ms) | {'DETECTED' if tls['l7_signature_detected'] else 'BLIND (Encrypted)'} | TLS hides HTTP headers without MITM/keylog |",
        "",
    ]
    if extra_iperf:
        lines.extend(
            [
                "## Bulk TCP Baseline (iperf3)",
                "",
                f"- Plaintext TCP Throughput: **{extra_iperf.get('mbps', 'N/A')} Mbps** (Retransmits: {extra_iperf.get('retransmits', 'N/A')})",
                "",
            ]
        )

    lines.extend(
        [
            "## Key Takeaways for Architecture & Defense",
            "",
            "1. **Inspection Blind Spot in TLS 1.3**: Identical malicious HTTP `User-Agent` payloads trigger Suricata signature rules immediately over plaintext HTTP, but are opaque inside TLS 1.3 (Suricata sees SNI, certificate metadata, and JA3/JA4 fingerprints only).",
            "2. **CPU vs. Latency Trade-off**: TLS increases endpoint request latency due to asymmetric/symmetric crypto, while passive IDS CPU on encrypted flows shifts from deep HTTP payload matching to TLS handshake/flow tracking unless SSL/TLS inspection (MITM proxy) is deployed.",
            "3. **Value of Anomaly & Metadata Detection**: Because encrypted payloads defeat L7 signatures, combining Suricata TLS metadata (JA3/SNI) with flow/rate-based anomaly detection remains effective regardless of encryption.",
            "",
        ]
    )
    return "\n".join(lines)


def print_rich_summary(plain: Dict[str, Any], tls: Dict[str, Any]) -> None:
    if not HAS_RICH:
        print(render_markdown(plain, tls, None))
        return
    console = Console()
    console.print(Panel.fit("[bold cyan]Plaintext vs. TLS Encrypted Traffic IDS Benchmark[/bold cyan]"))
    table = Table(title="Benchmark Summary")
    table.add_column("Metric", style="bold")
    table.add_column("Plaintext HTTP", justify="right", style="green")
    table.add_column("Encrypted TLS/HTTPS", justify="right", style="yellow")

    rows = [
        ("Throughput (Mbps)", str(plain["throughput_mbps"]), str(tls["throughput_mbps"])),
        ("Request Rate (req/s)", str(plain["rps"]), str(tls["rps"])),
        ("Latency Mean / p95 / p99 (ms)", f"{plain['latency_mean_ms']} / {plain['latency_p95_ms']} / {plain['latency_p99_ms']}", f"{tls['latency_mean_ms']} / {tls['latency_p95_ms']} / {tls['latency_p99_ms']}"),
        ("Suricata Avg / Peak CPU (%)", f"{plain['suricata_avg_cpu_pct']} / {plain['suricata_peak_cpu_pct']}", f"{tls['suricata_avg_cpu_pct']} / {tls['suricata_peak_cpu_pct']}"),
        ("Suricata Avg RSS (MB)", str(plain["suricata_avg_rss_mb"]), str(tls["suricata_avg_rss_mb"])),
        ("Packet Drop Rate (%)", f"{plain['packet_drop_rate_pct']}%", f"{tls['packet_drop_rate_pct']}%"),
        ("L7 Payload Rule (SID 9000108)", f"DETECTED ({plain['l7_alert_latency_ms']} ms)" if plain["l7_signature_detected"] else "MISSED", f"DETECTED" if tls["l7_signature_detected"] else "[red]BLIND (TLS)[/red]"),
    ]
    for r in rows:
        table.add_row(*r)
    console.print(table)


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Plaintext vs TLS Encrypted IDS Benchmark")
    parser.add_argument("--duration", type=int, default=10, help="Seconds per phase (default: 10)")
    parser.add_argument("--concurrency", type=int, default=8, help="Concurrent HTTP/TLS workers")
    parser.add_argument("--plain-port", type=int, default=18080)
    parser.add_argument("--tls-port", type=int, default=18443)
    parser.add_argument("--cert", type=Path, required=True, help="Path to TLS certificate PEM")
    parser.add_argument("--key", type=Path, required=True, help="Path to TLS private key PEM")
    parser.add_argument("--suricata-pid", type=int, default=None)
    parser.add_argument("--eve", type=Path, default=Path("/var/log/suricata/eve.json"))
    parser.add_argument("--iperf-json", type=Path, default=None)
    parser.add_argument("--out-dir", type=Path, default=repo_root / "reports")
    args = parser.parse_args()

    print(f"[benchmark] Phase 1: Plaintext HTTP workload ({args.duration}s, concurrency={args.concurrency})...")
    plain_res = run_phase(
        "Plaintext HTTP", args.plain_port, args.duration, args.concurrency, None, None, args.suricata_pid, args.eve
    )

    print(f"[benchmark] Phase 2: Encrypted TLS/HTTPS workload ({args.duration}s, concurrency={args.concurrency})...")
    tls_res = run_phase(
        "Encrypted TLS/HTTPS", args.tls_port, args.duration, args.concurrency, args.cert, args.key, args.suricata_pid, args.eve
    )

    extra_iperf: Optional[Dict[str, Any]] = None
    if args.iperf_json and args.iperf_json.exists():
        try:
            ip_data = json.loads(args.iperf_json.read_text(encoding="utf-8"))
            sum_sent = ip_data.get("end", {}).get("sum_sent", {})
            extra_iperf = {
                "mbps": round(sum_sent.get("bits_per_second", 0.0) / 1_000_000.0, 2),
                "retransmits": sum_sent.get("retransmits", 0),
            }
        except Exception:
            pass

    print_rich_summary(plain_res, tls_res)

    args.out_dir.mkdir(parents=True, exist_ok=True)
    ts_tag = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    md_path = args.out_dir / f"encrypted_benchmark_{ts_tag}.md"
    json_path = args.out_dir / f"encrypted_benchmark_{ts_tag}.json"

    md_path.write_text(render_markdown(plain_res, tls_res, extra_iperf), encoding="utf-8")
    json_path.write_text(
        json.dumps({"plaintext": plain_res, "tls": tls_res, "iperf3": extra_iperf}, indent=2),
        encoding="utf-8",
    )
    print(f"\nSaved benchmark reports:\n  - {md_path}\n  - {json_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

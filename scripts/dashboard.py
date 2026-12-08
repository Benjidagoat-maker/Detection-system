#!/usr/bin/env python3
"""
Real-Time Rich Terminal Dashboard for Suricata (Signature) + Anomaly Detection.

Reads Suricata eve.json, logs/anomaly_alerts.jsonl, and logs/anomaly_metrics.jsonl
incrementally in real time and renders:
  - Engine & Resource Header (Mode, Interface, PID, CPU/RAM, Drops)
  - Top Talkers
  - Port Scan & Recon Alerts
  - DoS / Traffic Spikes (PPS bar sparkline + flood alerts)
  - Unified Signature vs. Anomaly Live Alert Feed
"""

from __future__ import annotations

import argparse
import json
import os
import time
from collections import Counter, defaultdict, deque
from datetime import datetime
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple

try:
    import psutil
except ImportError:
    psutil = None

from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

STATE_FILE = Path("/run/suricata-detection-system.state")
PID_FILE = Path("/run/suricata-detection-system.pid")

SPARK_CHARS = "▁▂▃▄▅▆▇█"


def sparkline(values: List[float], width: int = 24) -> str:
    if not values:
        return "─" * width
    tail = values[-width:]
    mx = max(tail) if max(tail) > 0 else 1.0
    chars = []
    for v in tail:
        idx = min(len(SPARK_CHARS) - 1, int((v / mx) * (len(SPARK_CHARS) - 1)))
        chars.append(SPARK_CHARS[idx])
    return "".join(chars)


class IncrementalReader:
    """Tail a JSONL file from beginning or EOF without re-parsing old lines."""

    def __init__(self, path: Path, from_start: bool = True) -> None:
        self.path = path
        self.offset = 0
        self.inode: Optional[int] = None
        self.from_start = from_start
        self._initialized = False

    def read_new(self) -> List[Dict[str, Any]]:
        if not self.path.exists():
            return []
        stat = self.path.stat()
        if self.inode != stat.st_ino or stat.st_size < self.offset:
            self.inode = stat.st_ino
            self.offset = 0 if (self.from_start or self._initialized) else stat.st_size
        elif not self._initialized and not self.from_start:
            self.offset = stat.st_size

        self._initialized = True
        records: List[Dict[str, Any]] = []
        with self.path.open("r", encoding="utf-8", errors="replace") as fh:
            fh.seek(self.offset)
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
            self.offset = fh.tell()
        return records


class DashboardState:
    """In-memory sliding state updated from Suricata + Anomaly JSONL streams."""

    def __init__(self) -> None:
        self.talker_events: Counter[str] = Counter()
        self.talker_bytes: Counter[str] = Counter()
        self.talker_alerts: Counter[str] = Counter()
        self.talker_protos: Dict[str, set] = defaultdict(set)

        self.scan_alerts: Deque[Dict[str, Any]] = deque(maxlen=15)
        self.dos_alerts: Deque[Dict[str, Any]] = deque(maxlen=15)
        self.live_feed: Deque[Dict[str, Any]] = deque(maxlen=30)

        self.pps_history: Deque[float] = deque(maxlen=40)
        self.z_history: Deque[float] = deque(maxlen=40)

        self.suricata_alert_count = 0
        self.anomaly_alert_count = 0
        self.kernel_packets = 0
        self.kernel_drops = 0
        self.latest_pps = 0.0
        self.latest_bps = 0.0

    def ingest_suricata(self, records: List[Dict[str, Any]]) -> None:
        for rec in records:
            etype = rec.get("event_type", "")
            src_ip = rec.get("src_ip")
            proto = rec.get("proto", "")
            if src_ip:
                self.talker_events[src_ip] += 1
                if proto:
                    self.talker_protos[src_ip].add(proto)

            if etype == "flow":
                flow = rec.get("flow", {})
                if src_ip:
                    self.talker_bytes[src_ip] += int(flow.get("bytes_toserver", 0)) + int(
                        flow.get("bytes_toclient", 0)
                    )
            elif etype == "stats":
                stats = rec.get("stats", {})
                cap = stats.get("capture", {})
                if cap:
                    self.kernel_packets = int(cap.get("kernel_packets", self.kernel_packets))
                    self.kernel_drops = int(cap.get("kernel_drops", self.kernel_drops))
            elif etype == "alert":
                self.suricata_alert_count += 1
                alert = rec.get("alert", {})
                sig = alert.get("signature", "Alert")
                sid = int(alert.get("signature_id", 0))
                cat = alert.get("category", "")
                action = alert.get("action", "allowed")
                if src_ip:
                    self.talker_alerts[src_ip] += 1

                entry = {
                    "ts": str(rec.get("timestamp", ""))[11:19] or datetime.now().strftime("%H:%M:%S"),
                    "source": "SURICATA",
                    "sid_or_cls": f"SID:{sid}",
                    "action": action,
                    "src": f"{src_ip or '?'}:{rec.get('src_port', '-')}",
                    "dst": f"{rec.get('dest_ip', '?')}:{rec.get('dest_port', '-')}",
                    "msg": sig,
                }
                self.live_feed.appendleft(entry)

                sig_upper = sig.upper()
                if "SCAN" in sig_upper or "RECON" in sig_upper or "PROBE" in sig_upper or 9000100 <= sid < 9000200:
                    self.scan_alerts.appendleft(entry)
                if "DOS" in sig_upper or "FLOOD" in sig_upper or 9000200 <= sid < 9000300:
                    self.dos_alerts.appendleft(entry)

    def ingest_anomaly_alerts(self, records: List[Dict[str, Any]]) -> None:
        for rec in records:
            self.anomaly_alert_count += 1
            cls_name = rec.get("classification", "anomaly")
            src_ip = rec.get("src_ip", "?")
            self.talker_alerts[src_ip] += 1
            entry = {
                "ts": str(rec.get("timestamp", ""))[11:19] or datetime.now().strftime("%H:%M:%S"),
                "source": "ANOMALY",
                "sid_or_cls": f"z={rec.get('max_z_score', 0)}",
                "action": "flagged",
                "src": src_ip,
                "dst": f"{rec.get('dest_ip', '?')}:{rec.get('dest_port', '-')}",
                "msg": f"{cls_name} (iforest={rec.get('iforest_score', 0)})",
            }
            self.live_feed.appendleft(entry)
            if "scan" in cls_name:
                self.scan_alerts.appendleft(entry)
            if "flood" in cls_name:
                self.dos_alerts.appendleft(entry)

    def ingest_anomaly_metrics(self, records: List[Dict[str, Any]]) -> None:
        for rec in records:
            pps = float(rec.get("pps", 0.0))
            bps = float(rec.get("bps", 0.0))
            z = float(rec.get("max_z_score", 0.0))
            self.latest_pps = pps
            self.latest_bps = bps
            self.pps_history.append(pps)
            self.z_history.append(z)


def get_engine_info() -> Dict[str, str]:
    info = {"status": "STOPPED", "mode": "-", "interface": "-", "cpu": "-", "mem": "-"}
    if STATE_FILE.exists():
        for line in STATE_FILE.read_text(encoding="utf-8", errors="ignore").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                info[k.strip().lower()] = v.strip()

    if PID_FILE.exists():
        try:
            pid = int(PID_FILE.read_text().strip())
            if psutil and psutil.pid_exists(pid):
                proc = psutil.Process(pid)
                info["status"] = f"RUNNING (PID {pid})"
                info["cpu"] = f"{proc.cpu_percent(interval=None):.1f}%"
                info["mem"] = f"{proc.memory_info().rss / (1024 * 1024):.1f} MB"
            elif os.path.exists(f"/proc/{pid}"):
                info["status"] = f"RUNNING (PID {pid})"
        except Exception:
            pass
    return info


def build_layout(state: DashboardState, engine: Dict[str, str]) -> Layout:
    layout = Layout()
    layout.split_column(
        Layout(name="header", size=4),
        Layout(name="middle", ratio=1),
        Layout(name="bottom", ratio=1),
    )
    layout["middle"].split_row(
        Layout(name="talkers", ratio=1),
        Layout(name="scans", ratio=1),
        Layout(name="dos", ratio=1),
    )

    # Header
    drop_pct = (
        f"{(state.kernel_drops / state.kernel_packets * 100):.2f}%"
        if state.kernel_packets > 0
        else "0.00%"
    )
    hdr_text = Text()
    status_style = "bold green" if "RUNNING" in engine["status"] else "bold yellow"
    hdr_text.append("Detection-System Live SOC Monitor  |  ", style="bold cyan")
    hdr_text.append(f"Suricata: {engine['status']}", style=status_style)
    hdr_text.append(f"  |  Mode: {engine.get('mode', '-').upper()}  |  Iface: {engine.get('interface', '-')}\n")
    hdr_text.append(
        f"CPU: {engine['cpu']}  |  RAM: {engine['mem']}  |  "
        f"Pkts: {state.kernel_packets}  |  Drops: {state.kernel_drops} ({drop_pct})  |  "
        f"Sig Alerts: {state.suricata_alert_count}  |  Anomaly Alerts: {state.anomaly_alert_count}  |  "
        f"PPS: {state.latest_pps:.1f}"
    )
    layout["header"].update(Panel(hdr_text, border_style="cyan"))

    # Top Talkers
    t_table = Table(expand=True, show_edge=False)
    t_table.add_column("Source IP", style="bold")
    t_table.add_column("Events", justify="right")
    t_table.add_column("KB", justify="right")
    t_table.add_column("Alerts", justify="right", style="red")
    t_table.add_column("Protos")
    for ip, cnt in state.talker_events.most_common(8):
        kb = state.talker_bytes[ip] / 1024.0
        protos = ",".join(sorted(state.talker_protos[ip]))[:12] or "-"
        t_table.add_row(ip, str(cnt), f"{kb:.1f}", str(state.talker_alerts[ip]), protos)
    layout["talkers"].update(Panel(t_table, title="Top Talkers", border_style="blue"))

    # Port Scans
    s_table = Table(expand=True, show_edge=False)
    s_table.add_column("Time", width=8)
    s_table.add_column("Engine", width=8)
    s_table.add_column("Source -> Target")
    s_table.add_column("Detail")
    for item in list(state.scan_alerts)[:8]:
        s_table.add_row(item["ts"], item["source"], f"{item['src']} -> {item['dst']}", item["msg"][:36])
    layout["scans"].update(Panel(s_table, title="Port Scan & Recon Alerts", border_style="yellow"))

    # DoS & Spikes
    dos_lines = [
        f"[bold]PPS Trend:[/bold] [green]{sparkline(list(state.pps_history))}[/green] ({state.latest_pps:.1f}/s)",
        f"[bold]Max-Z Trend:[/bold] [magenta]{sparkline(list(state.z_history))}[/magenta]",
        "",
    ]
    for item in list(state.dos_alerts)[:5]:
        dos_lines.append(f"[red]{item['ts']}[/red] [{item['source']}] {item['src']} -> {item['msg'][:36]}")
    if not state.dos_alerts:
        dos_lines.append("[dim]No DoS flood spikes observed yet.[/dim]")
    layout["dos"].update(Panel("\n".join(dos_lines), title="DoS & Traffic Spikes", border_style="red"))

    # Signature vs. Anomaly Unified Feed
    f_table = Table(expand=True, show_edge=False)
    f_table.add_column("Time", width=8)
    f_table.add_column("Detector", width=10)
    f_table.add_column("ID / Score", width=12)
    f_table.add_column("Action", width=9)
    f_table.add_column("Source -> Destination", width=32)
    f_table.add_column("Alert / Anomaly Classification")
    for item in list(state.live_feed)[:12]:
        det_style = "cyan" if item["source"] == "SURICATA" else "magenta"
        act_style = "bold red" if item["action"] in ("blocked", "dropped", "drop") else "yellow"
        f_table.add_row(
            item["ts"],
            f"[{det_style}]{item['source']}[/{det_style}]",
            item["sid_or_cls"],
            f"[{act_style}]{item['action']}[/{act_style}]",
            f"{item['src']} -> {item['dst']}",
            item["msg"],
        )
    layout["bottom"].update(Panel(f_table, title="Signature vs. Anomaly Live Feed (Ctrl+C to exit)", border_style="green"))
    return layout


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Live Rich IDS/IPS Terminal Dashboard")
    parser.add_argument("--eve", type=Path, default=Path("/var/log/suricata/eve.json"))
    parser.add_argument("--anomaly-alerts", type=Path, default=repo_root / "logs" / "anomaly_alerts.jsonl")
    parser.add_argument("--anomaly-metrics", type=Path, default=repo_root / "logs" / "anomaly_metrics.jsonl")
    parser.add_argument("--refresh", type=float, default=1.0, help="Refresh interval in seconds")
    parser.add_argument("--tail-only", action="store_true", help="Only display new events arriving after launch")
    args = parser.parse_args()

    from_start = not args.tail_only
    eve_reader = IncrementalReader(args.eve, from_start=from_start)
    anom_reader = IncrementalReader(args.anomaly_alerts, from_start=from_start)
    metric_reader = IncrementalReader(args.anomaly_metrics, from_start=from_start)

    state = DashboardState()
    console = Console()

    try:
        with Live(build_layout(state, get_engine_info()), console=console, screen=True, refresh_per_second=2) as live:
            while True:
                state.ingest_suricata(eve_reader.read_new())
                state.ingest_anomaly_alerts(anom_reader.read_new())
                state.ingest_anomaly_metrics(metric_reader.read_new())
                live.update(build_layout(state, get_engine_info()))
                time.sleep(args.refresh)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())

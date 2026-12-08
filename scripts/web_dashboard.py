#!/usr/bin/env python3
"""
Lightweight Local Web Monitor for Suricata + Anomaly Detection.

Zero external web frameworks required (uses Python stdlib http.server).
Serves a single-page live SOC dashboard at http://127.0.0.1:8080 polling /api/state.
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict

# Reuse incremental reader and state tracker from dashboard.py
sys.path.insert(0, str(Path(__file__).resolve().parent))
from dashboard import DashboardState, IncrementalReader, get_engine_info  # noqa: E402

HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Detection-System | Live IDS/IPS Monitor</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; background: #0d1117; color: #e6edf3; margin: 0; padding: 20px; }
  h1 { margin: 0 0 8px 0; color: #58a6ff; font-size: 1.4rem; }
  .bar { display: flex; gap: 16px; flex-wrap: wrap; background: #161b22; padding: 12px 16px; border-radius: 8px; border: 1px solid #30363d; margin-bottom: 16px; }
  .stat { font-size: 0.9rem; }
  .stat strong { color: #79c0ff; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 16px; margin-bottom: 16px; }
  .card { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 14px; }
  .card h2 { margin: 0 0 10px 0; font-size: 1rem; color: #ffa657; border-bottom: 1px solid #30363d; padding-bottom: 6px; }
  table { width: 100%; border-collapse: collapse; font-size: 0.84rem; }
  th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid #21262d; }
  th { color: #8b949e; }
  .badge-sig { background: #1f6feb33; color: #58a6ff; padding: 2px 6px; border-radius: 4px; font-weight: 600; }
  .badge-anom { background: #a371f733; color: #d2a8ff; padding: 2px 6px; border-radius: 4px; font-weight: 600; }
  .badge-drop { background: #f8514933; color: #ff7b72; padding: 2px 6px; border-radius: 4px; font-weight: 600; }
</style>
</head>
<body>
  <h1>Detection-System — Live Signature vs. Anomaly Monitor</h1>
  <div class="bar" id="status-bar">Loading telemetry...</div>
  <div class="grid">
    <div class="card">
      <h2>Top Talkers</h2>
      <table><thead><tr><th>Source IP</th><th>Events</th><th>KB</th><th>Alerts</th></tr></thead><tbody id="talkers"></tbody></table>
    </div>
    <div class="card">
      <h2>Port Scan &amp; DoS Highlights</h2>
      <table><thead><tr><th>Time</th><th>Engine</th><th>Source</th><th>Detail</th></tr></thead><tbody id="scans"></tbody></table>
    </div>
  </div>
  <div class="card">
    <h2>Unified Signature vs. Anomaly Live Feed</h2>
    <table>
      <thead><tr><th>Time</th><th>Detector</th><th>ID / Z-Score</th><th>Action</th><th>Source &rarr; Dest</th><th>Message</th></tr></thead>
      <tbody id="feed"></tbody>
    </table>
  </div>
<script>
async function refresh() {
  try {
    const res = await fetch('/api/state');
    const d = await res.json();
    document.getElementById('status-bar').innerHTML = `
      <div class="stat">Engine: <strong>${d.engine.status}</strong></div>
      <div class="stat">Mode: <strong>${(d.engine.mode || '-').toUpperCase()}</strong></div>
      <div class="stat">Iface: <strong>${d.engine.interface || '-'}</strong></div>
      <div class="stat">CPU / RAM: <strong>${d.engine.cpu} / ${d.engine.mem}</strong></div>
      <div class="stat">Suricata Alerts: <strong>${d.suricata_alerts}</strong></div>
      <div class="stat">Anomaly Alerts: <strong>${d.anomaly_alerts}</strong></div>
      <div class="stat">PPS: <strong>${d.latest_pps.toFixed(1)}</strong></div>
      <div class="stat">Kernel Drops: <strong>${d.kernel_drops} / ${d.kernel_packets}</strong></div>
    `;
    document.getElementById('talkers').innerHTML = d.top_talkers.map(t =>
      `<tr><td>${t.ip}</td><td>${t.events}</td><td>${t.kb.toFixed(1)}</td><td>${t.alerts}</td></tr>`
    ).join('');
    const highlights = [...d.scan_alerts, ...d.dos_alerts].slice(0, 10);
    document.getElementById('scans').innerHTML = highlights.map(a =>
      `<tr><td>${a.ts}</td><td>${a.source}</td><td>${a.src}</td><td>${a.msg}</td></tr>`
    ).join('');
    document.getElementById('feed').innerHTML = d.live_feed.map(f => {
      const cls = f.source === 'SURICATA' ? 'badge-sig' : 'badge-anom';
      const actCls = (f.action === 'blocked' || f.action === 'drop') ? 'badge-drop' : '';
      return `<tr>
        <td>${f.ts}</td>
        <td><span class="${cls}">${f.source}</span></td>
        <td>${f.sid_or_cls}</td>
        <td><span class="${actCls}">${f.action}</span></td>
        <td>${f.src} &rarr; ${f.dst}</td>
        <td>${f.msg}</td>
      </tr>`;
    }).join('');
  } catch (e) { console.error(e); }
}
refresh();
setInterval(refresh, 1500);
</script>
</body>
</html>
"""


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Lightweight Local Web IDS/IPS Monitor")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--eve", type=Path, default=Path("/var/log/suricata/eve.json"))
    parser.add_argument("--anomaly-alerts", type=Path, default=repo_root / "logs" / "anomaly_alerts.jsonl")
    parser.add_argument("--anomaly-metrics", type=Path, default=repo_root / "logs" / "anomaly_metrics.jsonl")
    args = parser.parse_args()

    state = DashboardState()
    lock = threading.Lock()
    eve_reader = IncrementalReader(args.eve, from_start=True)
    anom_reader = IncrementalReader(args.anomaly_alerts, from_start=True)
    metric_reader = IncrementalReader(args.anomaly_metrics, from_start=True)

    def poll_loop() -> None:
        while True:
            eve_new = eve_reader.read_new()
            anom_new = anom_reader.read_new()
            met_new = metric_reader.read_new()
            with lock:
                state.ingest_suricata(eve_new)
                state.ingest_anomaly_alerts(anom_new)
                state.ingest_anomaly_metrics(met_new)
            time.sleep(1.0)

    threading.Thread(target=poll_loop, daemon=True).start()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/api/state":
                with lock:
                    payload: Dict[str, Any] = {
                        "engine": get_engine_info(),
                        "suricata_alerts": state.suricata_alert_count,
                        "anomaly_alerts": state.anomaly_alert_count,
                        "kernel_packets": state.kernel_packets,
                        "kernel_drops": state.kernel_drops,
                        "latest_pps": state.latest_pps,
                        "top_talkers": [
                            {
                                "ip": ip,
                                "events": cnt,
                                "kb": state.talker_bytes[ip] / 1024.0,
                                "alerts": state.talker_alerts[ip],
                            }
                            for ip, cnt in state.talker_events.most_common(8)
                        ],
                        "scan_alerts": list(state.scan_alerts)[:8],
                        "dos_alerts": list(state.dos_alerts)[:8],
                        "live_feed": list(state.live_feed)[:25],
                    }
                body = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                body = HTML_PAGE.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"[web-dashboard] Serving live IDS/IPS monitor at http://{args.host}:{args.port} (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

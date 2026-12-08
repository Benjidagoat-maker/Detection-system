#!/usr/bin/env python3
"""
Signature (Suricata) vs. Anomaly (Isolation Forest / Statistical) Comparison Tool.

Ingests:
  - Suricata EVE JSON log (/var/log/suricata/eve.json)
  - Anomaly Detector JSONL log (logs/anomaly_alerts.jsonl)
  - Attack Simulator ground-truth timeline (logs/sim_events.jsonl)

Computes detection coverage, first-detection latency, benign false-positive rates,
and complementarity metrics, rendering Rich console tables and a Markdown/JSON report.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table

    HAS_RICH = True
except ImportError:
    HAS_RICH = False


def parse_iso_epoch(ts_str: str) -> Optional[float]:
    """Parse Suricata or Python ISO-8601 timestamp into UTC epoch seconds."""
    if not ts_str:
        return None
    try:
        cleaned = ts_str.replace("Z", "+00:00")
        # Suricata formats offsets like +0000 without colon on some builds
        if len(cleaned) >= 5 and cleaned[-5] in ("+", "-") and ":" not in cleaned[-5:]:
            cleaned = cleaned[:-2] + ":" + cleaned[-2:]
        return datetime.fromisoformat(cleaned).timestamp()
    except Exception:
        return None


def load_jsonl(path: Path) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    if not path.exists():
        return records
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return records


def extract_suricata_alerts(eve_records: List[Dict[str, Any]], custom_only: bool = False) -> List[Dict[str, Any]]:
    alerts: List[Dict[str, Any]] = []
    for rec in eve_records:
        if rec.get("event_type") != "alert":
            continue
        alert = rec.get("alert", {})
        sid = int(alert.get("signature_id", 0))
        if custom_only and not (9000000 <= sid <= 9999999):
            continue
        epoch = parse_iso_epoch(rec.get("timestamp", ""))
        if epoch is None:
            continue
        alerts.append(
            {
                "epoch": epoch,
                "timestamp": rec.get("timestamp"),
                "sid": sid,
                "signature": alert.get("signature", "Unknown"),
                "category": alert.get("category", "unknown"),
                "severity": alert.get("severity", 3),
                "action": alert.get("action", "allowed"),
                "src_ip": rec.get("src_ip", ""),
                "dest_ip": rec.get("dest_ip", ""),
                "dest_port": rec.get("dest_port", 0),
            }
        )
    alerts.sort(key=lambda a: a["epoch"])
    return alerts


def extract_anomaly_alerts(anom_records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    alerts: List[Dict[str, Any]] = []
    for rec in anom_records:
        epoch = rec.get("epoch") or parse_iso_epoch(rec.get("timestamp", ""))
        if epoch is None:
            continue
        alerts.append(
            {
                "epoch": float(epoch),
                "timestamp": rec.get("timestamp", ""),
                "classification": rec.get("classification", "unknown"),
                "iforest_score": rec.get("iforest_score", 0.0),
                "max_z_score": rec.get("max_z_score", 0.0),
                "src_ip": rec.get("src_ip", ""),
                "dest_ip": rec.get("dest_ip", ""),
            }
        )
    alerts.sort(key=lambda a: a["epoch"])
    return alerts


def pair_scenarios(sim_records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Pair start/end ground-truth markers from logs/sim_events.jsonl."""
    open_scenarios: Dict[str, Dict[str, Any]] = {}
    paired: List[Dict[str, Any]] = []
    for rec in sim_records:
        name = rec.get("scenario", "unknown")
        phase = rec.get("phase", "")
        epoch = float(rec.get("epoch", 0.0))
        if phase == "start":
            open_scenarios[name] = {
                "scenario": name,
                "category": rec.get("category", "unknown"),
                "target": rec.get("target", ""),
                "start_epoch": epoch,
                "end_epoch": epoch + 10.0,
            }
        elif phase == "end" and name in open_scenarios:
            item = open_scenarios.pop(name)
            item["end_epoch"] = max(epoch, item["start_epoch"])
            paired.append(item)
    paired.extend(open_scenarios.values())
    paired.sort(key=lambda s: s["start_epoch"])
    return paired


def analyze_comparison(
    suri_alerts: List[Dict[str, Any]],
    anom_alerts: List[Dict[str, Any]],
    scenarios: List[Dict[str, Any]],
    grace_seconds: float = 3.0,
) -> Dict[str, Any]:
    scenario_results: List[Dict[str, Any]] = []

    for sc in scenarios:
        w_start = sc["start_epoch"] - 0.5
        w_end = sc["end_epoch"] + grace_seconds

        s_hits = [a for a in suri_alerts if w_start <= a["epoch"] <= w_end]
        a_hits = [a for a in anom_alerts if w_start <= a["epoch"] <= w_end]

        s_lat = round(max(0.0, s_hits[0]["epoch"] - sc["start_epoch"]), 3) if s_hits else None
        a_lat = round(max(0.0, a_hits[0]["epoch"] - sc["start_epoch"]), 3) if a_hits else None

        scenario_results.append(
            {
                "scenario": sc["scenario"],
                "category": sc["category"],
                "duration_s": round(sc["end_epoch"] - sc["start_epoch"], 2),
                "suricata_detected": len(s_hits) > 0,
                "suricata_alert_count": len(s_hits),
                "suricata_first_latency_s": s_lat,
                "suricata_top_sids": [sid for sid, _ in Counter(h["sid"] for h in s_hits).most_common(3)],
                "anomaly_detected": len(a_hits) > 0,
                "anomaly_alert_count": len(a_hits),
                "anomaly_first_latency_s": a_lat,
                "anomaly_classes": [c for c, _ in Counter(h["classification"] for h in a_hits).most_common(3)],
            }
        )

    attack_scenarios = [r for r in scenario_results if r["category"] != "benign"]
    benign_scenarios = [r for r in scenario_results if r["category"] == "benign"]

    s_attack_detected = sum(1 for r in attack_scenarios if r["suricata_detected"])
    a_attack_detected = sum(1 for r in attack_scenarios if r["anomaly_detected"])
    s_fp = sum(r["suricata_alert_count"] for r in benign_scenarios)
    a_fp = sum(r["anomaly_alert_count"] for r in benign_scenarios)

    s_latencies = [r["suricata_first_latency_s"] for r in attack_scenarios if r["suricata_first_latency_s"] is not None]
    a_latencies = [r["anomaly_first_latency_s"] for r in attack_scenarios if r["anomaly_first_latency_s"] is not None]

    summary = {
        "total_suricata_alerts": len(suri_alerts),
        "total_anomaly_alerts": len(anom_alerts),
        "attack_scenarios_total": len(attack_scenarios),
        "suricata_scenarios_detected": s_attack_detected,
        "anomaly_scenarios_detected": a_attack_detected,
        "suricata_avg_latency_s": round(sum(s_latencies) / len(s_latencies), 3) if s_latencies else None,
        "anomaly_avg_latency_s": round(sum(a_latencies) / len(a_latencies), 3) if a_latencies else None,
        "benign_false_positives_suricata": s_fp,
        "benign_false_positives_anomaly": a_fp,
        "suricata_only_scenarios": [
            r["scenario"] for r in attack_scenarios if r["suricata_detected"] and not r["anomaly_detected"]
        ],
        "anomaly_only_scenarios": [
            r["scenario"] for r in attack_scenarios if r["anomaly_detected"] and not r["suricata_detected"]
        ],
    }

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": summary,
        "scenarios": scenario_results,
        "suricata_by_signature": dict(Counter(a["signature"] for a in suri_alerts).most_common(15)),
        "anomaly_by_class": dict(Counter(a["classification"] for a in anom_alerts).most_common(15)),
    }


def render_markdown_report(report: Dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "# Signature (Suricata) vs. Anomaly (Isolation Forest) Comparison Report",
        "",
        f"Generated at: `{report['generated_at']}`",
        "",
        "## Executive Summary",
        "",
        "| Metric | Signature IDS (Suricata) | Anomaly Detector (Isolation Forest) |",
        "|---|---:|---:|",
        f"| Total Alerts Recorded | {s['total_suricata_alerts']} | {s['total_anomaly_alerts']} |",
        f"| Attack Scenarios Detected | {s['suricata_scenarios_detected']} / {s['attack_scenarios_total']} | {s['anomaly_scenarios_detected']} / {s['attack_scenarios_total']} |",
        f"| Avg First-Detection Latency (s) | {s['suricata_avg_latency_s'] if s['suricata_avg_latency_s'] is not None else 'N/A'} | {s['anomaly_avg_latency_s'] if s['anomaly_avg_latency_s'] is not None else 'N/A'} |",
        f"| False Positives in Benign Baseline | {s['benign_false_positives_suricata']} | {s['benign_false_positives_anomaly']} |",
        "",
        "## Scenario-by-Scenario Breakdown",
        "",
        "| Scenario | Category | Suricata Hits (Latency) | Anomaly Hits (Latency) |",
        "|---|---|---:|---:|",
    ]
    for r in report["scenarios"]:
        s_str = f"{r['suricata_alert_count']} ({r['suricata_first_latency_s']}s)" if r["suricata_detected"] else "0 (Missed)"
        a_str = f"{r['anomaly_alert_count']} ({r['anomaly_first_latency_s']}s)" if r["anomaly_detected"] else "0 (Missed)"
        lines.append(f"| `{r['scenario']}` | {r['category']} | {s_str} | {a_str} |")

    lines.extend(
        [
            "",
            "## Top Suricata Signatures Triggered",
            "",
        ]
    )
    if report["suricata_by_signature"]:
        for sig, cnt in report["suricata_by_signature"].items():
            lines.append(f"- **{cnt}x** — {sig}")
    else:
        lines.append("- None recorded.")

    lines.extend(["", "## Anomaly Classifications Triggered", ""])
    if report["anomaly_by_class"]:
        for cls_name, cnt in report["anomaly_by_class"].items():
            lines.append(f"- **{cnt}x** — `{cls_name}`")
    else:
        lines.append("- None recorded.")

    return "\n".join(lines) + "\n"


def print_rich_report(report: Dict[str, Any]) -> None:
    s = report["summary"]
    if not HAS_RICH:
        print(render_markdown_report(report))
        return

    console = Console()
    console.print(Panel.fit("[bold cyan]Signature (Suricata) vs. Anomaly (Isolation Forest) Comparison[/bold cyan]"))

    sum_table = Table(title="Detection & Latency Summary")
    sum_table.add_column("Metric", style="bold")
    sum_table.add_column("Suricata (Signature)", justify="right", style="cyan")
    sum_table.add_column("Isolation Forest (Anomaly)", justify="right", style="magenta")

    sum_table.add_row("Total Alerts", str(s["total_suricata_alerts"]), str(s["total_anomaly_alerts"]))
    sum_table.add_row(
        "Scenarios Detected",
        f"{s['suricata_scenarios_detected']} / {s['attack_scenarios_total']}",
        f"{s['anomaly_scenarios_detected']} / {s['attack_scenarios_total']}",
    )
    sum_table.add_row(
        "Avg First-Detection Latency",
        f"{s['suricata_avg_latency_s']}s" if s["suricata_avg_latency_s"] is not None else "N/A",
        f"{s['anomaly_avg_latency_s']}s" if s["anomaly_avg_latency_s"] is not None else "N/A",
    )
    sum_table.add_row(
        "Benign Baseline False Positives",
        str(s["benign_false_positives_suricata"]),
        str(s["benign_false_positives_anomaly"]),
    )
    console.print(sum_table)

    if report["scenarios"]:
        sc_table = Table(title="Per-Scenario Comparison")
        sc_table.add_column("Scenario", style="bold")
        sc_table.add_column("Category")
        sc_table.add_column("Suricata Alerts (Latency)", justify="right")
        sc_table.add_column("Anomaly Alerts (Latency)", justify="right")

        for r in report["scenarios"]:
            s_cell = (
                f"[green]{r['suricata_alert_count']}[/green] ({r['suricata_first_latency_s']}s)"
                if r["suricata_detected"]
                else "[red]0[/red]"
            )
            a_cell = (
                f"[green]{r['anomaly_alert_count']}[/green] ({r['anomaly_first_latency_s']}s)"
                if r["anomaly_detected"]
                else "[red]0[/red]"
            )
            sc_table.add_row(r["scenario"], r["category"], s_cell, a_cell)
        console.print(sc_table)


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Compare Suricata Signature vs Anomaly Detector Results")
    parser.add_argument("--eve", type=Path, default=Path("/var/log/suricata/eve.json"))
    parser.add_argument("--anomaly", type=Path, default=repo_root / "logs" / "anomaly_alerts.jsonl")
    parser.add_argument("--sim", type=Path, default=repo_root / "logs" / "sim_events.jsonl")
    parser.add_argument("--custom-only", action="store_true", help="Count only custom SIDs (9000000+)")
    parser.add_argument("--grace", type=float, default=3.0, help="Grace window (seconds) after scenario end")
    parser.add_argument("--out-dir", type=Path, default=repo_root / "reports")
    args = parser.parse_args()

    eve_records = load_jsonl(args.eve)
    anom_records = load_jsonl(args.anomaly)
    sim_records = load_jsonl(args.sim)

    suri_alerts = extract_suricata_alerts(eve_records, custom_only=args.custom_only)
    anom_alerts = extract_anomaly_alerts(anom_records)
    scenarios = pair_scenarios(sim_records)

    report = analyze_comparison(suri_alerts, anom_alerts, scenarios, grace_seconds=args.grace)
    print_rich_report(report)

    args.out_dir.mkdir(parents=True, exist_ok=True)
    ts_tag = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    md_path = args.out_dir / f"comparison_{ts_tag}.md"
    json_path = args.out_dir / f"comparison_{ts_tag}.json"
    md_path.write_text(render_markdown_report(report), encoding="utf-8")
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\nSaved comparison reports:\n  - {md_path}\n  - {json_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Unit and smoke tests for Detection-system Python modules and Suricata/Snort rules."""

from __future__ import annotations

import re
import socket
import struct
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import anomaly_detector as ad  # noqa: E402
import compare_detectors as cd  # noqa: E402


def make_eth_ipv4_tcp(src_ip: str, dst_ip: str, sport: int, dport: int, flags: int, payload_len: int = 0) -> bytes:
    eth = b"\x00" * 12 + struct.pack("!H", 0x0800)
    tot_len = 20 + 20 + payload_len
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        tot_len,
        1234,
        0,
        64,
        6,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    tcp_hdr = struct.pack("!HHLLBBHHH", sport, dport, 100, 0, 0x50, flags, 65535, 0, 0)
    return eth + ip_hdr + tcp_hdr + (b"X" * payload_len)


class TestRulesIntegrity(unittest.TestCase):
    def test_custom_rules_have_unique_sids_and_valid_actions(self) -> None:
        for rule_file in ["custom-ids.rules", "custom-ips.rules", "snort-local.rules"]:
            path = REPO_ROOT / "rules" / rule_file
            self.assertTrue(path.exists(), f"Missing {path}")
            sids = []
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                self.assertRegex(
                    stripped,
                    r"^(alert|drop|reject|pass)\s+(tcp|udp|icmp|http|ip)\s+",
                    f"Invalid rule header at {rule_file}:{lineno}",
                )
                m = re.search(r"sid:(\d+);", stripped)
                self.assertIsNotNone(m, f"Missing sid at {rule_file}:{lineno}")
                sids.append(int(m.group(1)))
            self.assertEqual(len(sids), len(set(sids)), f"Duplicate SIDs found in {rule_file}")
            self.assertGreaterEqual(len(sids), 10, f"Expected >= 10 rules in {rule_file}")


class TestAnomalyDetector(unittest.TestCase):
    def test_parse_ipv4_tcp_xmas_packet(self) -> None:
        raw = make_eth_ipv4_tcp("192.168.1.50", "192.168.1.10", 54321, 8080, flags=0x29)  # FIN+PSH+URG
        pkt = ad.parse_ipv4_packet(raw, ts=1000.0)
        self.assertIsNotNone(pkt)
        assert pkt is not None
        self.assertEqual(pkt.src_ip, "192.168.1.50")
        self.assertEqual(pkt.dst_ip, "192.168.1.10")
        self.assertEqual(pkt.dst_port, 8080)
        self.assertEqual(pkt.tcp_flags, 0x29)

    def test_feature_extraction_and_model_scoring(self) -> None:
        model = ad.HybridAnomalyModel.default_bootstrap()

        # Benign window: low PPS, single port 80, normal ACK/PSH traffic
        benign_pkts = [
            ad.PacketSummary(1.0 + i * 0.2, "10.0.0.5", "10.0.0.10", 6, 300, 40000 + i, 80, 0x18)
            for i in range(6)
        ]
        feats = ad.extract_features_for_window(benign_pkts, window_seconds=2.0)
        vec_benign, _ = feats["10.0.0.5"]
        res_benign = model.score(vec_benign)
        self.assertFalse(res_benign["is_anomaly"])

        # Port scan window: 40 distinct ports with XMAS flags in 2s
        scan_pkts = [
            ad.PacketSummary(1.0 + i * 0.02, "10.0.0.99", "10.0.0.10", 6, 60, 50000 + i, 1000 + i, 0x29)
            for i in range(40)
        ]
        feats_scan = ad.extract_features_for_window(scan_pkts, window_seconds=2.0)
        vec_scan, meta_scan = feats_scan["10.0.0.99"]
        self.assertEqual(meta_scan["unique_dst_ports"], 40)
        res_scan = model.score(vec_scan)
        self.assertTrue(res_scan["is_anomaly"])
        self.assertEqual(res_scan["classification"], "malformed_tcp_scan")

        # Save & reload roundtrip
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "model.pkl"
            model.save(p)
            loaded = ad.HybridAnomalyModel.load(p)
            self.assertTrue(loaded.score(vec_scan)["is_anomaly"])


class TestComparisonEngine(unittest.TestCase):
    def test_compare_detectors_pipeline(self) -> None:
        sim_records = [
            {"epoch": 100.0, "phase": "start", "scenario": "benign_baseline", "category": "benign", "target": "127.0.0.1"},
            {"epoch": 105.0, "phase": "end", "scenario": "benign_baseline", "category": "benign", "target": "127.0.0.1"},
            {"epoch": 110.0, "phase": "start", "scenario": "nmap_syn_scan", "category": "port_scan", "target": "127.0.0.1"},
            {"epoch": 113.0, "phase": "end", "scenario": "nmap_syn_scan", "category": "port_scan", "target": "127.0.0.1"},
        ]
        eve_records = [
            {
                "timestamp": "1970-01-01T00:01:50.500000+0000",
                "event_type": "alert",
                "src_ip": "127.0.0.1",
                "dest_ip": "127.0.0.1",
                "dest_port": 80,
                "alert": {"signature_id": 9000101, "signature": "CUSTOM RECON Nmap TCP SYN Scan Detected", "category": "Attempted Information Leak"},
            }
        ]
        anom_records = [
            {
                "epoch": 112.0,
                "timestamp": "1970-01-01T00:01:52+00:00",
                "classification": "port_scan_anomaly",
                "iforest_score": -0.15,
                "max_z_score": 8.2,
                "src_ip": "127.0.0.1",
                "dest_ip": "127.0.0.1",
            }
        ]

        suri = cd.extract_suricata_alerts(eve_records)
        anom = cd.extract_anomaly_alerts(anom_records)
        scenarios = cd.pair_scenarios(sim_records)
        report = cd.analyze_comparison(suri, anom, scenarios)

        self.assertEqual(report["summary"]["suricata_scenarios_detected"], 1)
        self.assertEqual(report["summary"]["anomaly_scenarios_detected"], 1)
        self.assertEqual(report["summary"]["benign_false_positives_suricata"], 0)
        self.assertEqual(report["summary"]["benign_false_positives_anomaly"], 0)
        md = cd.render_markdown_report(report)
        self.assertIn("nmap_syn_scan", md)


if __name__ == "__main__":
    unittest.main()

import sys
import unittest
from pathlib import Path

import pandas as pd

# Ensure pipeline/ is importable
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "pipeline"))

from correlate_logs import (  # noqa: E402
    build_cowrie_sessions,
    correlate_flows,
    hash_ip,
    parse_timestamp,
)
from train_classifier import ALLOWED_FEATURES, train_and_evaluate  # noqa: E402


class TestCorrelateLogs(unittest.TestCase):
    def test_parse_timestamp_iso_and_epoch(self) -> None:
        iso = parse_timestamp("2026-11-29T10:00:00Z")
        epoch = parse_timestamp(iso)
        self.assertIsNotNone(iso)
        self.assertAlmostEqual(iso, epoch, places=4)
        self.assertIsNone(parse_timestamp(""))
        self.assertIsNone(parse_timestamp(None))

    def test_empty_inputs_return_empty_dataframe(self) -> None:
        df = correlate_flows([], [], [])
        self.assertTrue(df.empty)
        self.assertIn("src_ip_hash", df.columns)
        self.assertNotIn("src_ip", df.columns)

    def test_timestamp_window_boundary(self) -> None:
        cowrie = [
            {
                "eventid": "cowrie.session.connect",
                "session": "s1",
                "src_ip": "1.2.3.4",
                "timestamp": "2026-11-29T10:00:00Z",
            },
            {
                "eventid": "cowrie.session.connect",
                "session": "s2",
                "src_ip": "5.6.7.8",
                "timestamp": "2026-11-29T10:00:00Z",
            },
        ]
        conn = [
            # Exactly +5.0s -> should match
            {
                "ts": "2026-11-29T10:00:05Z",
                "uid": "u1",
                "id.orig_h": "1.2.3.4",
                "duration": 0.2,
                "orig_bytes": 100,
                "resp_bytes": 100,
                "orig_pkts": 3,
                "resp_pkts": 3,
            },
            # +5.1s -> outside +/- 5s window, should NOT match
            {
                "ts": "2026-11-29T10:00:05.100000Z",
                "uid": "u2",
                "id.orig_h": "5.6.7.8",
                "duration": 0.2,
                "orig_bytes": 100,
                "resp_bytes": 100,
                "orig_pkts": 3,
                "resp_pkts": 3,
            },
        ]
        df = correlate_flows(cowrie, conn, [], window_seconds=5.0)
        self.assertEqual(len(df), 1)
        self.assertEqual(df.iloc[0]["uid"], "u1")
        self.assertEqual(df.iloc[0]["src_ip_hash"], hash_ip("1.2.3.4"))
        self.assertEqual(df.iloc[0]["hassh"], "unknown")

    def test_zero_packets_division_safety(self) -> None:
        cowrie = [
            {
                "eventid": "cowrie.session.connect",
                "session": "s_zero",
                "src_ip": "9.9.9.9",
                "timestamp": "2026-11-29T10:00:00Z",
            }
        ]
        conn = [
            {
                "ts": "2026-11-29T10:00:00Z",
                "uid": "u_zero",
                "id.orig_h": "9.9.9.9",
                "duration": 0.0,
                "orig_bytes": 0,
                "resp_bytes": 0,
                "orig_pkts": 0,
                "resp_pkts": 0,
            }
        ]
        df = correlate_flows(cowrie, conn, [])
        self.assertEqual(len(df), 1)
        self.assertEqual(df.iloc[0]["bytes_per_packet"], 0.0)
        self.assertEqual(df.iloc[0]["pkt_ratio"], 0.0)

    def test_zeek_dash_sentinel_handling(self) -> None:
        cowrie = [
            {
                "eventid": "cowrie.session.connect",
                "session": "s_dash",
                "src_ip": "8.8.8.8",
                "timestamp": "2026-11-29T10:00:00Z",
            }
        ]
        conn = [
            {
                "ts": "2026-11-29T10:00:00Z",
                "uid": "u_dash",
                "id.orig_h": "8.8.8.8",
                "duration": "-",
                "orig_bytes": "-",
                "resp_bytes": None,
                "orig_pkts": "2",
                "resp_pkts": 0,
            }
        ]
        df = correlate_flows(cowrie, conn, [])
        self.assertEqual(len(df), 1)
        self.assertEqual(df.iloc[0]["duration"], 0.0)
        self.assertEqual(df.iloc[0]["orig_bytes"], 0)
        self.assertEqual(df.iloc[0]["orig_pkts"], 2)

    def test_labeling_rules(self) -> None:
        events = [
            {"eventid": "cowrie.session.connect", "session": "scan", "src_ip": "1.1.1.1", "timestamp": "2026-11-29T10:00:00Z"},
            {"eventid": "cowrie.session.connect", "session": "brute", "src_ip": "2.2.2.2", "timestamp": "2026-11-29T10:00:00Z"},
            {"eventid": "cowrie.login.failed", "session": "brute", "src_ip": "2.2.2.2", "timestamp": "2026-11-29T10:00:01Z"},
            {"eventid": "cowrie.session.connect", "session": "expl", "src_ip": "3.3.3.3", "timestamp": "2026-11-29T10:00:00Z"},
            {"eventid": "cowrie.login.success", "session": "expl", "src_ip": "3.3.3.3", "timestamp": "2026-11-29T10:00:01Z"},
            {"eventid": "cowrie.command.input", "session": "expl", "src_ip": "3.3.3.3", "timestamp": "2026-11-29T10:00:02Z"},
        ]
        labels = {s["session"]: s["label"] for s in build_cowrie_sessions(events)}
        self.assertEqual(labels["scan"], "Scanner")
        self.assertEqual(labels["brute"], "Automated_BruteForce")
        self.assertEqual(labels["expl"], "Interactive_Exploiter")

    def test_load_zeek_records_directory_and_gzip(self) -> None:
        import gzip
        import json
        import tempfile
        from correlate_logs import load_zeek_records

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            (tmp_dir / "conn.log").write_text(
                json.dumps({"uid": "u1", "id.orig_h": "1.1.1.1"}) + "\n",
                encoding="utf-8",
            )
            with gzip.open(tmp_dir / "conn.19_00_00-20_00_00.log.gz", "wt", encoding="utf-8") as gz:
                gz.write(json.dumps({"uid": "u2", "id.orig_h": "2.2.2.2"}) + "\n")
                gz.write(json.dumps({"uid": "u1", "id.orig_h": "1.1.1.1"}) + "\n")
            with gzip.open(tmp_dir / "ssh.19_00_00-20_00_00.log.gz", "wt", encoding="utf-8") as gz:
                gz.write(json.dumps({"uid": "u2", "hassh": "abc123"}) + "\n")

            conn_recs, ssh_recs = load_zeek_records(tmp_dir)
            self.assertEqual({r["uid"] for r in conn_recs}, {"u1", "u2"})
            self.assertEqual(len(conn_recs), 2)
            self.assertEqual(len(ssh_recs), 1)


class TestTrainClassifier(unittest.TestCase):
    def test_excludes_payload_and_raw_ip_columns(self) -> None:
        rows = []
        for i in range(10):
            rows.append(
                {
                    "duration": 0.2 + i * 0.01,
                    "orig_bytes": 200,
                    "resp_bytes": 200,
                    "orig_pkts": 4,
                    "resp_pkts": 4,
                    "bytes_per_packet": 50.0,
                    "pkt_ratio": 1.0,
                    "hassh": "hash_scan",
                    "username": "root",
                    "password": "secret",
                    "src_ip": "1.2.3.4",
                    "label": "Scanner",
                }
            )
            rows.append(
                {
                    "duration": 25.0 + i,
                    "orig_bytes": 8000,
                    "resp_bytes": 12000,
                    "orig_pkts": 80,
                    "resp_pkts": 70,
                    "bytes_per_packet": 133.3,
                    "pkt_ratio": 1.14,
                    "hassh": "hash_expl",
                    "username": "admin",
                    "password": "123",
                    "src_ip": "5.6.7.8",
                    "label": "Interactive_Exploiter",
                }
            )
        df = pd.DataFrame(rows)
        res = train_and_evaluate(df, test_size=0.3)
        used_features = set(res["importance_df"]["feature"].tolist())
        for forbidden in ("username", "password", "src_ip"):
            self.assertNotIn(forbidden, used_features)
        self.assertTrue(any(f in ALLOWED_FEATURES or f.startswith("hassh_") for f in used_features))


class TestLiveDashboard(unittest.TestCase):
    def test_build_dashboard_payload_and_http_endpoints(self) -> None:
        import json
        import threading
        import urllib.request
        from http.server import ThreadingHTTPServer
        from live_dashboard import build_dashboard_payload, create_handler

        root = Path(__file__).resolve().parents[1]
        cowrie_path = root / "sample_data" / "mock_cowrie.json"
        zeek_path = root / "sample_data" / "mock_conn.log"

        payload = build_dashboard_payload(cowrie_path, zeek_path)
        self.assertEqual(payload["total_flows"], 30)
        self.assertEqual(payload["class_counts"]["Scanner"], 10)
        self.assertEqual(payload["class_counts"]["Automated_BruteForce"], 10)
        self.assertEqual(payload["class_counts"]["Interactive_Exploiter"], 10)
        self.assertGreater(len(payload["top_hassh"]), 0)

        handler = create_handler(cowrie_path, zeek_path, refresh_seconds=3)
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/live", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                api_data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(api_data["total_flows"], 30)

            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                html = resp.read().decode("utf-8")
                self.assertIn("NDR &amp; Encrypted Botnet Fingerprinting", html)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()

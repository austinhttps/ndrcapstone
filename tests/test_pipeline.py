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

    def test_pass1_aggregations_on_sample_data(self) -> None:
        from live_dashboard import CANONICAL_CLASSES, build_dashboard_payload

        root = Path(__file__).resolve().parents[1]
        cowrie_path = root / "sample_data" / "mock_cowrie.json"
        zeek_path = root / "sample_data" / "mock_conn.log"

        payload = build_dashboard_payload(cowrie_path, zeek_path, enable_geoip=False)

        # Timeline
        timeline = payload["timeline"]
        self.assertEqual(timeline["granularity"], "hour")
        self.assertGreater(len(timeline["buckets"]), 0)
        bucket_sum = 0
        for bucket in timeline["buckets"]:
            cls_sum = sum(bucket[c] for c in CANONICAL_CLASSES)
            self.assertEqual(bucket["total"], cls_sum)
            bucket_sum += bucket["total"]
        self.assertEqual(bucket_sum, 30)

        # Class profiles in canonical order
        profiles = payload["class_profiles"]
        self.assertEqual([p["label"] for p in profiles], list(CANONICAL_CLASSES))
        for profile in profiles:
            self.assertEqual(profile["count"], 10)
            for metric in (
                "median_duration_s",
                "median_orig_pkt_rate",
                "median_byte_asymmetry",
                "median_bytes_per_packet",
            ):
                self.assertIsInstance(profile[metric], float)
                self.assertGreaterEqual(profile[metric], 0.0)

        # Connection states
        conn_states = payload["conn_states"]
        self.assertGreater(len(conn_states), 0)
        self.assertEqual(sum(s["count"] for s in conn_states), 30)
        for state in conn_states:
            self.assertIn("state", state)
            self.assertIn("pct", state)
            self.assertTrue(state["description"])

        # Top ASNs & HASSH behavior mix
        self.assertLessEqual(len(payload["top_asns"]), 8)
        self.assertGreater(len(payload["top_hassh"]), 0)
        for item in payload["top_hassh"]:
            self.assertIn(item["dominant_class"], CANONICAL_CLASSES)
            self.assertEqual(set(item["class_counts"].keys()), set(CANONICAL_CLASSES))
            self.assertEqual(sum(item["class_counts"].values()), item["count"])

        # 24h activity metadata & recent_flows conn_state
        activity = payload["activity_24h"]
        for key in ("total", "prev_24h_total", "delta_vs_prev_24h", "class_counts", "unique_ips", "unique_hassh"):
            self.assertIn(key, activity)
        self.assertGreater(len(payload["recent_flows"]), 0)
        for flow in payload["recent_flows"]:
            self.assertIn("conn_state", flow)

    def test_synthetic_timeline_granularities_and_empty_nat_guards(self) -> None:
        import json
        import tempfile
        from unittest.mock import patch
        from live_dashboard import CANONICAL_CLASSES, build_dashboard_payload

        def _write_logs(base: Path, pairs: list[tuple[str, str, str]]) -> tuple[Path, Path]:
            cowrie_file = base / "live_cowrie.json"
            zeek_file = base / "live_conn.log"
            cowrie_lines = []
            zeek_lines = []
            for idx, (ts_iso, ip, state) in enumerate(pairs):
                cowrie_lines.append(
                    json.dumps(
                        {
                            "eventid": "cowrie.session.connect",
                            "session": f"sess_{idx}",
                            "src_ip": ip,
                            "timestamp": ts_iso,
                        }
                    )
                )
                zeek_lines.append(
                    json.dumps(
                        {
                            "ts": ts_iso,
                            "uid": f"uid_{idx}",
                            "id.orig_h": ip,
                            "duration": 1.0,
                            "orig_bytes": 100,
                            "resp_bytes": 200,
                            "orig_pkts": 2,
                            "resp_pkts": 2,
                            "conn_state": state,
                        }
                    )
                )
            cowrie_file.write_text("\n".join(cowrie_lines) + "\n", encoding="utf-8")
            zeek_file.write_text("\n".join(zeek_lines) + "\n", encoding="utf-8")
            return cowrie_file, zeek_file

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            # <= 48h span -> hourly granularity with contiguous zero-filled gap buckets
            hourly_dir = tmp_dir / "hourly"
            hourly_dir.mkdir()
            c_hr, z_hr = _write_logs(
                hourly_dir,
                [
                    ("2026-12-01T10:15:00Z", "10.0.0.1", "SF"),
                    ("2026-12-01T13:45:00Z", "10.0.0.2", "S0"),
                ],
            )
            hr_payload = build_dashboard_payload(c_hr, z_hr, enable_geoip=False)
            self.assertEqual(hr_payload["timeline"]["granularity"], "hour")
            buckets = hr_payload["timeline"]["buckets"]
            self.assertEqual(
                [b["bucket_utc"] for b in buckets],
                [
                    "2026-12-01T10:00:00Z",
                    "2026-12-01T11:00:00Z",
                    "2026-12-01T12:00:00Z",
                    "2026-12-01T13:00:00Z",
                ],
            )
            self.assertEqual([b["total"] for b in buckets], [1, 0, 0, 1])

            # Exactly 48.0h span -> still hourly granularity (49 contiguous buckets)
            boundary_dir = tmp_dir / "boundary_48h"
            boundary_dir.mkdir()
            c_b48, z_b48 = _write_logs(
                boundary_dir,
                [
                    ("2026-12-01T00:00:00Z", "10.0.0.1", "SF"),
                    ("2026-12-03T00:00:00Z", "10.0.0.2", "SF"),
                ],
            )
            b48_payload = build_dashboard_payload(c_b48, z_b48, enable_geoip=False)
            self.assertEqual(b48_payload["timeline"]["granularity"], "hour")
            self.assertEqual(len(b48_payload["timeline"]["buckets"]), 49)

            # > 48h span -> daily granularity with contiguous zero-filled days
            daily_dir = tmp_dir / "daily"
            daily_dir.mkdir()
            c_day, z_day = _write_logs(
                daily_dir,
                [
                    ("2026-12-01T10:00:00Z", "10.0.0.1", "SF"),
                    ("2026-12-04T12:00:00Z", "10.0.0.2", "S0"),
                ],
            )
            day_payload = build_dashboard_payload(c_day, z_day, enable_geoip=False)
            self.assertEqual(day_payload["timeline"]["granularity"], "day")
            day_buckets = day_payload["timeline"]["buckets"]
            self.assertEqual(
                [b["bucket_utc"] for b in day_buckets],
                [
                    "2026-12-01T00:00:00Z",
                    "2026-12-02T00:00:00Z",
                    "2026-12-03T00:00:00Z",
                    "2026-12-04T00:00:00Z",
                ],
            )
            self.assertEqual([b["total"] for b in day_buckets], [1, 0, 0, 1])

            # Missing files -> empty df guard
            empty_payload = build_dashboard_payload(
                tmp_dir / "missing_cowrie.json",
                tmp_dir / "missing_conn.log",
                enable_geoip=False,
            )
            self.assertEqual(empty_payload["total_flows"], 0)
            self.assertEqual(empty_payload["timeline"], {"granularity": "hour", "buckets": []})
            self.assertEqual([p["label"] for p in empty_payload["class_profiles"]], list(CANONICAL_CLASSES))
            self.assertTrue(all(p["count"] == 0 and p["median_duration_s"] == 0.0 for p in empty_payload["class_profiles"]))
            self.assertEqual(empty_payload["conn_states"], [])
            self.assertEqual(empty_payload["top_asns"], [])
            self.assertEqual(empty_payload["top_hassh"], [])
            self.assertEqual(empty_payload["activity_24h"]["total"], 0)
            self.assertIsNone(empty_payload["source_info"]["last_flow_utc"])

            # Non-empty df where all timestamps coerce to NaT & metrics contain NaN/Inf
            nat_df = pd.DataFrame(
                [
                    {
                        "uid": "u1",
                        "src_ip_hash": "a" * 64,
                        "country": "US",
                        "city": "-",
                        "asn": "AS1",
                        "timestamp": "not-a-timestamp",
                        "duration": float("nan"),
                        "orig_bytes": float("inf"),
                        "resp_bytes": 0,
                        "orig_pkts": 1,
                        "resp_pkts": 0,
                        "bytes_per_packet": float("inf"),
                        "pkt_ratio": 1.0,
                        "orig_pkt_rate": float("nan"),
                        "byte_asymmetry": float("nan"),
                        "conn_state": "S0",
                        "hassh": "h1",
                        "label": "Scanner",
                    }
                ]
            )
            with patch("live_dashboard.correlate_flows", return_value=nat_df):
                nat_payload = build_dashboard_payload(c_hr, z_hr, enable_geoip=False)
            self.assertEqual(nat_payload["timeline"], {"granularity": "hour", "buckets": []})
            self.assertIsNone(nat_payload["source_info"]["last_flow_utc"])
            serialized = json.dumps(nat_payload, allow_nan=False)
            self.assertNotIn("NaN", serialized)

    def test_synthetic_profiles_states_asns_hassh_tiebreak_and_activity_24h(self) -> None:
        from datetime import datetime, timedelta, timezone
        from unittest.mock import patch
        from live_dashboard import build_dashboard_payload

        now = datetime.now(timezone.utc)
        ts_recent_1 = (now - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        ts_recent_2 = (now - timedelta(hours=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        ts_prev = (now - timedelta(hours=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
        ts_old = (now - timedelta(hours=60)).strftime("%Y-%m-%dT%H:%M:%SZ")

        # 10 distinct ASNs to verify top 8 limit + sorting; tied HASSH classes; known medians
        rows = [
            # 3 Scanner flows with durations [1.0, 3.0, 9.0] -> median 3.0
            {
                "uid": "u1", "src_ip_hash": "1" * 64, "country": "US", "city": "-", "asn": "AS10",
                "timestamp": ts_recent_1, "duration": 1.0, "orig_bytes": 100, "resp_bytes": 100,
                "orig_pkts": 2, "resp_pkts": 2, "bytes_per_packet": 10.0, "pkt_ratio": 1.0,
                "orig_pkt_rate": 2.0, "byte_asymmetry": 0.5, "conn_state": "SF",
                "hassh": "hassh_tie3", "label": "Scanner",
            },
            {
                "uid": "u2", "src_ip_hash": "2" * 64, "country": "US", "city": "-", "asn": "AS10",
                "timestamp": ts_recent_2, "duration": 3.0, "orig_bytes": 200, "resp_bytes": 200,
                "orig_pkts": 4, "resp_pkts": 4, "bytes_per_packet": 20.0, "pkt_ratio": 1.0,
                "orig_pkt_rate": 4.0, "byte_asymmetry": 1.5, "conn_state": "S0",
                "hassh": "hassh_tie2", "label": "Scanner",
            },
            {
                "uid": "u3", "src_ip_hash": "3" * 64, "country": "DE", "city": "-", "asn": "AS02",
                "timestamp": ts_prev, "duration": 9.0, "orig_bytes": 300, "resp_bytes": 300,
                "orig_pkts": 6, "resp_pkts": 6, "bytes_per_packet": 30.0, "pkt_ratio": 1.0,
                "orig_pkt_rate": 6.0, "byte_asymmetry": 2.5, "conn_state": "RSTO",
                "hassh": "hassh_other", "label": "Scanner",
            },
            # BruteForce flow (excluded from 24h recent because ts_old)
            {
                "uid": "u4", "src_ip_hash": "4" * 64, "country": "DE", "city": "-", "asn": "AS03",
                "timestamp": ts_old, "duration": 5.0, "orig_bytes": 500, "resp_bytes": 500,
                "orig_pkts": 10, "resp_pkts": 10, "bytes_per_packet": 50.0, "pkt_ratio": 1.0,
                "orig_pkt_rate": 8.0, "byte_asymmetry": 1.0, "conn_state": "SF",
                "hassh": "hassh_tie3", "label": "Automated_BruteForce",
            },
            {
                "uid": "u5", "src_ip_hash": "5" * 64, "country": "FR", "city": "-", "asn": "AS04",
                "timestamp": ts_old, "duration": 5.0, "orig_bytes": 500, "resp_bytes": 500,
                "orig_pkts": 10, "resp_pkts": 10, "bytes_per_packet": 50.0, "pkt_ratio": 1.0,
                "orig_pkt_rate": 8.0, "byte_asymmetry": 1.0, "conn_state": "CUSTOM_STATE",
                "hassh": "hassh_tie2", "label": "Automated_BruteForce",
            },
            # Exploiter flow tying hassh_tie3 (1 Scanner, 1 Brute, 1 Exploiter -> Interactive_Exploiter wins)
            {
                "uid": "u6", "src_ip_hash": "6" * 64, "country": "JP", "city": "-", "asn": "AS05",
                "timestamp": ts_old, "duration": 12.0, "orig_bytes": 1000, "resp_bytes": 2000,
                "orig_pkts": 20, "resp_pkts": 20, "bytes_per_packet": 75.0, "pkt_ratio": 1.0,
                "orig_pkt_rate": 1.5, "byte_asymmetry": 0.25, "conn_state": "S0",
                "hassh": "hassh_tie3", "label": "Interactive_Exploiter",
            },
        ]
        # Add 5 more distinct ASNs so total unique ASNs > 8
        for idx, asn in enumerate(("AS06", "AS07", "AS08", "AS09", "AS11"), start=7):
            rows.append(
                {
                    "uid": f"u{idx}", "src_ip_hash": str(idx % 10) * 64, "country": "GB", "city": "-",
                    "asn": asn, "timestamp": ts_old, "duration": 12.0, "orig_bytes": 1000, "resp_bytes": 2000,
                    "orig_pkts": 20, "resp_pkts": 20, "bytes_per_packet": 75.0, "pkt_ratio": 1.0,
                    "orig_pkt_rate": 1.5, "byte_asymmetry": 0.25, "conn_state": "SF",
                    "hassh": "hassh_other", "label": "Interactive_Exploiter",
                }
            )
        synth_df = pd.DataFrame(rows)

        with (
            patch("live_dashboard.load_cowrie_records", return_value=[]),
            patch("live_dashboard.load_zeek_records", return_value=([], [])),
            patch("live_dashboard.correlate_flows", return_value=synth_df),
        ):
            payload = build_dashboard_payload(Path("live/cowrie.json"), Path("live/conn.log"), enable_geoip=False)

        # Class profiles medians
        profiles = {p["label"]: p for p in payload["class_profiles"]}
        self.assertEqual(profiles["Scanner"]["median_duration_s"], 3.0)
        self.assertEqual(profiles["Scanner"]["median_orig_pkt_rate"], 4.0)
        self.assertEqual(profiles["Scanner"]["median_byte_asymmetry"], 1.5)
        self.assertEqual(profiles["Scanner"]["median_bytes_per_packet"], 20.0)

        # Conn states mapping + sorting (-count, state)
        states = {s["state"]: s for s in payload["conn_states"]}
        self.assertEqual(payload["conn_states"][0]["state"], "SF")
        self.assertEqual(states["SF"]["description"], "Normal establishment & termination")
        self.assertEqual(states["CUSTOM_STATE"]["description"], "Other / Unclassified state")
        self.assertEqual(states["S0"]["pct"], round((2 / len(rows)) * 100.0, 2))

        # Top 8 ASNs, AS10 first (count=2), rest sorted ascending by asn
        self.assertEqual(len(payload["top_asns"]), 8)
        self.assertEqual(payload["top_asns"][0], {"asn": "AS10", "count": 2})

        # Top HASSH tie-breaking: Interactive_Exploiter > Automated_BruteForce > Scanner
        hassh_map = {h["hassh"]: h for h in payload["top_hassh"]}
        self.assertEqual(hassh_map["hassh_tie3"]["dominant_class"], "Interactive_Exploiter")
        self.assertEqual(hassh_map["hassh_tie2"]["dominant_class"], "Automated_BruteForce")

        # 24h activity deltas
        act = payload["activity_24h"]
        self.assertEqual(act["total"], 2)
        self.assertEqual(act["prev_24h_total"], 1)
        self.assertEqual(act["delta_vs_prev_24h"], 1)
        self.assertEqual(act["class_counts"], {"Scanner": 2, "Automated_BruteForce": 0, "Interactive_Exploiter": 0})
        self.assertEqual(act["unique_ips"], 2)
        self.assertEqual(act["unique_hassh"], 2)

    def test_source_info_sanitization_and_no_leaked_paths(self) -> None:
        import json
        import shutil
        import tempfile
        from live_dashboard import build_dashboard_payload

        root = Path(__file__).resolve().parents[1]
        sample_cowrie = root / "sample_data" / "mock_cowrie.json"
        sample_zeek = root / "sample_data" / "mock_conn.log"

        sample_payload = build_dashboard_payload(sample_cowrie, sample_zeek, enable_geoip=False)
        sample_info = sample_payload["source_info"]
        self.assertEqual(sample_info["mode"], "sample")
        self.assertIn("Sample Dataset", sample_info["sensor_status"])
        self.assertTrue(sample_info["cowrie_active"])
        self.assertTrue(sample_info["zeek_active"])
        self.assertRegex(sample_info["updated_utc"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        self.assertRegex(sample_info["last_flow_utc"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

        with tempfile.TemporaryDirectory() as tmp:
            secret_dir = Path(tmp) / "ec2_secret_sensor_dir"
            secret_dir.mkdir()
            live_cowrie = secret_dir / "prod_cowrie_audit.json"
            live_zeek = secret_dir / "prod_zeek_conn.log"
            shutil.copyfile(sample_cowrie, live_cowrie)
            shutil.copyfile(sample_zeek, live_zeek)

            live_payload = build_dashboard_payload(live_cowrie, live_zeek, enable_geoip=False)
            live_info = live_payload["source_info"]
            self.assertEqual(live_info["mode"], "live")
            self.assertEqual(live_info["sensor_status"], "Cowrie + Zeek Dual-Sensor Active (Encrypted Metadata Only)")
            self.assertTrue(live_info["cowrie_active"])
            self.assertTrue(live_info["zeek_active"])

            raw_json = json.dumps(live_payload, allow_nan=False)
            for forbidden in (
                str(live_cowrie),
                str(live_zeek),
                "ec2_secret_sensor_dir",
                "prod_cowrie_audit.json",
                "prod_zeek_conn.log",
            ):
                self.assertNotIn(forbidden, raw_json)

    def test_cli_export_json_flags(self) -> None:
        import json
        import subprocess
        import tempfile

        root = Path(__file__).resolve().parents[1]
        cowrie_path = root / "sample_data" / "mock_cowrie.json"
        zeek_path = root / "sample_data" / "mock_conn.log"

        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "nested" / "snapshot" / "live.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(root / "pipeline" / "live_dashboard.py"),
                    "--cowrie",
                    str(cowrie_path),
                    "--zeek",
                    str(zeek_path),
                    "--export-json",
                    str(out_file),
                    "--limit",
                    "5",
                    "--no-geoip",
                    "--pretty",
                ],
                cwd=str(root),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertTrue(out_file.is_file())

            raw_text = out_file.read_text(encoding="utf-8")
            self.assertIn("\n  ", raw_text)
            self.assertNotIn("NaN", raw_text)
            for leaked in ("mock_cowrie.json", "mock_conn.log", str(cowrie_path), str(zeek_path)):
                self.assertNotIn(leaked, raw_text)

            data = json.loads(raw_text)
            self.assertEqual(data["total_flows"], 30)
            self.assertEqual(len(data["recent_flows"]), 5)
            self.assertEqual(data["source_info"]["mode"], "sample")

    def test_http_server_static_assets_config_and_traversal_protection(self) -> None:
        import http.client
        import json
        import threading
        from http.server import ThreadingHTTPServer
        from live_dashboard import create_handler

        root = Path(__file__).resolve().parents[1]
        cowrie_path = root / "sample_data" / "mock_cowrie.json"
        zeek_path = root / "sample_data" / "mock_conn.log"

        handler = create_handler(cowrie_path, zeek_path, refresh_seconds=7, limit=10, enable_geoip=False)
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            def _get(req_path: str) -> tuple[int, dict[str, str], bytes]:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    conn.request("GET", req_path)
                    resp = conn.getresponse()
                    headers = {k.lower(): v for k, v in resp.getheaders()}
                    return resp.status, headers, resp.read()
                finally:
                    conn.close()

            for html_path in ("/", "/index.html", "/?source=foo"):
                status, headers, body = _get(html_path)
                self.assertEqual(status, 200)
                self.assertTrue(headers.get("content-type", "").startswith("text/html"))
                self.assertIn("NDR &amp; Encrypted Botnet Fingerprinting", body.decode("utf-8"))

            status, headers, _ = _get("/styles.css")
            self.assertEqual(status, 200)
            self.assertTrue(headers.get("content-type", "").startswith("text/css"))

            status, headers, _ = _get("/app.js")
            self.assertEqual(status, 200)
            self.assertTrue(headers.get("content-type", "").startswith("application/javascript"))

            status, headers, body = _get("/config.json")
            self.assertEqual(status, 200)
            self.assertEqual(headers.get("cache-control"), "no-store")
            self.assertEqual(
                json.loads(body.decode("utf-8")),
                {"telemetryUrl": "/api/live", "refreshSeconds": 7, "mode": "local"},
            )

            for api_path in ("/api/live", "/api/live?t=123"):
                status, headers, body = _get(api_path)
                self.assertEqual(status, 200)
                self.assertEqual(headers.get("cache-control"), "no-store")
                api_json = json.loads(body.decode("utf-8"))
                self.assertEqual(api_json["total_flows"], 30)
                self.assertIn("timeline", api_json)
                self.assertIn("class_profiles", api_json)

            for bad_path in ("/../pipeline/live_dashboard.py", "/..%2F..%2FREADME.md", "/missing_asset.js"):
                status, _, _ = _get(bad_path)
                self.assertEqual(status, 404, msg=f"Expected 404 for {bad_path}, got {status}")
        finally:
            server.shutdown()
            server.server_close()

    def test_static_assets_and_deployment_configs_smoke(self) -> None:
        import json

        root = Path(__file__).resolve().parents[1]

        cors = json.loads((root / "deploy" / "r2_cors.json").read_text(encoding="utf-8"))
        self.assertIn("https://ndr.austinmirando.com", cors["rules"][0]["allowed"]["origins"])
        self.assertIn("GET", cors["rules"][0]["allowed"]["methods"])

        static_cfg = json.loads((root / "web" / "config.json").read_text(encoding="utf-8"))
        self.assertEqual(static_cfg["mode"], "static")
        self.assertTrue(static_cfg["telemetryUrl"].startswith("https://"))
        self.assertIsInstance(static_cfg["refreshSeconds"], int)

        headers_text = (root / "web" / "_headers").read_text(encoding="utf-8")
        self.assertIn("/config.json", headers_text)
        self.assertIn("Cache-Control: no-store", headers_text)
        self.assertIn("X-Content-Type-Options: nosniff", headers_text)

        index_html = (root / "web" / "index.html").read_text(encoding="utf-8")
        for required_id in (
            'id="kpi-total"',
            'id="timeline-chart"',
            'id="class-bars"',
            'id="class-profiles"',
            'id="conn-state-bars"',
            'id="hassh-bars"',
            'id="asn-bars"',
            'id="country-bars"',
            'id="flows-body"',
            'id="source-info"',
            'id="live-dot"',
            'id="last-flow-pill"',
        ):
            self.assertIn(required_id, index_html)

        styles_css = (root / "web" / "styles.css").read_text(encoding="utf-8")
        self.assertIn("tabular-nums", styles_css)

    def test_ec2_exporter_uses_only_stdlib(self) -> None:
        import ast

        root = Path(__file__).resolve().parents[1]
        exporter_path = root / "deploy" / "ec2_export_r2.py"
        tree = ast.parse(exporter_path.read_text(encoding="utf-8"), filename=str(exporter_path))

        imported_roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported_roots.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported_roots.add(node.module.split(".")[0])

        non_stdlib = imported_roots - sys.stdlib_module_names
        self.assertEqual(non_stdlib, set(), msg=f"Non-stdlib imports found: {sorted(non_stdlib)}")

    def test_ec2_exporter_parity_with_live_dashboard(self) -> None:
        import gzip
        import json
        import shutil
        import tempfile
        from datetime import datetime, timezone

        root = Path(__file__).resolve().parents[1]
        deploy_dir = str(root / "deploy")
        if deploy_dir not in sys.path:
            sys.path.insert(0, deploy_dir)

        import ec2_export_r2  # noqa: E402
        from live_dashboard import build_dashboard_payload as pandas_build  # noqa: E402

        sample_cowrie = root / "sample_data" / "mock_cowrie.json"
        sample_zeek = root / "sample_data" / "mock_conn.log"

        expected = pandas_build(sample_cowrie, sample_zeek, limit=50, enable_geoip=False)
        actual = ec2_export_r2.build_dashboard_payload(
            sample_cowrie,
            sample_zeek,
            limit=50,
            enable_geoip=False,
        )
        # Normalize updated_utc timestamps generated milliseconds apart
        expected["source_info"]["updated_utc"] = "2026-01-01T00:00:00Z"
        actual["source_info"]["updated_utc"] = "2026-01-01T00:00:00Z"
        self.assertEqual(actual, expected)

        # Verify parity on multi-day .gz directory logs + zero raw path leakage in live mode
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            cowrie_dir = tmp_dir / "secret_cowrie_dir"
            zeek_dir = tmp_dir / "secret_zeek_dir" / "2026-12-01"
            cowrie_dir.mkdir(parents=True)
            zeek_dir.mkdir(parents=True)

            cowrie_events = [
                {
                    "eventid": "cowrie.session.connect",
                    "session": "s1",
                    "src_ip": "203.0.113.10",
                    "timestamp": "2026-12-01T10:00:00Z",
                },
                {
                    "eventid": "cowrie.login.failed",
                    "session": "s2",
                    "src_ip": "203.0.113.20",
                    "timestamp": "2026-12-04T12:00:00Z",
                },
            ]
            with gzip.open(cowrie_dir / "cowrie.json.2026-12-01.gz", "wt", encoding="utf-8") as fh:
                for ev in cowrie_events:
                    fh.write(json.dumps(ev) + "\n")

            conn_records = [
                {
                    "uid": "C1",
                    "id.orig_h": "203.0.113.10",
                    "ts": "2026-12-01T10:00:01Z",
                    "duration": 1.25,
                    "orig_bytes": 120,
                    "resp_bytes": 60,
                    "orig_pkts": 3,
                    "resp_pkts": 2,
                    "conn_state": "SF",
                },
                {
                    "uid": "C2",
                    "id.orig_h": "203.0.113.20",
                    "ts": "2026-12-04T12:00:02Z",
                    "duration": 4.5,
                    "orig_bytes": 800,
                    "resp_bytes": 400,
                    "orig_pkts": 10,
                    "resp_pkts": 8,
                    "conn_state": "RSTO",
                },
            ]
            with gzip.open(zeek_dir / "conn.10-00-00.log.gz", "wt", encoding="utf-8") as fh:
                for rec in conn_records:
                    fh.write(json.dumps(rec) + "\n")

            ssh_records = [{"uid": "C2", "hassh": "abcdef0123456789abcdef0123456789"}]
            with gzip.open(zeek_dir / "ssh.10-00-00.log.gz", "wt", encoding="utf-8") as fh:
                for rec in ssh_records:
                    fh.write(json.dumps(rec) + "\n")

            fixed_now = datetime(2026, 12, 4, 13, 0, 0, tzinfo=timezone.utc)
            zeek_root = tmp_dir / "secret_zeek_dir"
            exp_live = pandas_build(cowrie_dir, zeek_root, limit=50, enable_geoip=False)
            act_live = ec2_export_r2.build_dashboard_payload(
                cowrie_dir,
                zeek_root,
                limit=50,
                enable_geoip=False,
                now_utc=fixed_now,
            )
            self.assertEqual(act_live["source_info"]["mode"], "live")
            self.assertEqual(act_live["timeline"]["granularity"], "day")
            self.assertEqual(act_live["timeline"], exp_live["timeline"])
            self.assertEqual(act_live["class_profiles"], exp_live["class_profiles"])
            self.assertEqual(act_live["conn_states"], exp_live["conn_states"])
            self.assertEqual(act_live["top_hassh"], exp_live["top_hassh"])
            self.assertEqual(act_live["recent_flows"], exp_live["recent_flows"])

            raw_json = json.dumps(act_live, allow_nan=False)
            for forbidden in ("secret_cowrie_dir", "secret_zeek_dir", str(tmp_dir)):
                self.assertNotIn(forbidden, raw_json)

    def test_ec2_exporter_dry_run_cli_and_sigv4_upload(self) -> None:
        import json
        import subprocess
        import tempfile
        from datetime import datetime, timezone
        from unittest.mock import patch

        root = Path(__file__).resolve().parents[1]
        deploy_dir = str(root / "deploy")
        if deploy_dir not in sys.path:
            sys.path.insert(0, deploy_dir)

        import ec2_export_r2  # noqa: E402

        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "live.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(root / "deploy" / "ec2_export_r2.py"),
                    "--cowrie",
                    str(root / "sample_data" / "mock_cowrie.json"),
                    "--zeek",
                    str(root / "sample_data" / "mock_conn.log"),
                    "--no-geoip",
                    "--dry-run",
                    "--output",
                    str(out_file),
                ],
                cwd=str(root),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertIn("Dry-run OK:", proc.stdout)
            exported = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(exported["total_flows"], 30)

        # Deterministic SigV4 header verification
        body = b'{"total_flows":30}'
        fixed_dt = datetime(2026, 12, 13, 18, 0, 0, tzinfo=timezone.utc)
        headers = ec2_export_r2.sign_aws_sigv4_headers(
            method="PUT",
            url="https://acct123.r2.cloudflarestorage.com/ndr-telemetry/live.json",
            body=body,
            access_key_id="AKIAEXAMPLE",
            secret_access_key="secret-example-key",
            now_utc=fixed_dt,
        )
        self.assertEqual(headers["x-amz-date"], "20261213T180000Z")
        self.assertEqual(headers["Cache-Control"], "public, max-age=30")
        self.assertIn("AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261213/auto/s3/aws4_request", headers["Authorization"])
        self.assertIn("SignedHeaders=cache-control;content-type;host;x-amz-content-sha256;x-amz-date", headers["Authorization"])

        # Mocked R2 PUT upload (no live network)
        captured: dict[str, object] = {}

        class _FakeResp:
            status = 200

            def __enter__(self) -> "_FakeResp":
                return self

            def __exit__(self, *args: object) -> None:
                return None

        def _fake_urlopen(req: object, timeout: float = 0.0) -> _FakeResp:
            captured["url"] = req.full_url  # type: ignore[attr-defined]
            captured["method"] = req.get_method()  # type: ignore[attr-defined]
            captured["data"] = req.data  # type: ignore[attr-defined]
            captured["headers"] = dict(req.header_items())  # type: ignore[attr-defined]
            captured["timeout"] = timeout
            return _FakeResp()

        with patch("urllib.request.urlopen", side_effect=_fake_urlopen):
            status = ec2_export_r2.upload_to_r2_sigv4(
                body,
                account_id="acct123",
                access_key_id="AKIAEXAMPLE",
                secret_access_key="secret-example-key",
                bucket="ndr-telemetry",
                object_key="live.json",
                timeout=10.0,
            )

        self.assertEqual(status, 200)
        self.assertEqual(captured["url"], "https://acct123.r2.cloudflarestorage.com/ndr-telemetry/live.json")
        self.assertEqual(captured["method"], "PUT")
        self.assertEqual(captured["data"], body)
        self.assertEqual(captured["timeout"], 10.0)
        hdrs_lower = {k.lower(): v for k, v in captured["headers"].items()}  # type: ignore[union-attr]
        self.assertEqual(hdrs_lower["cache-control"], "public, max-age=30")
        self.assertTrue(hdrs_lower["authorization"].startswith("AWS4-HMAC-SHA256 "))

    def test_install_ec2_r2_timer_script_dry_run(self) -> None:
        import shutil
        import subprocess

        bash_bin = shutil.which("bash")
        if not bash_bin:
            self.skipTest("bash not available on PATH")

        root = Path(__file__).resolve().parents[1]
        script_rel = "deploy/install_ec2_r2_timer.sh"

        syntax = subprocess.run([bash_bin, "-n", script_rel], cwd=str(root), capture_output=True, text=True, check=False)
        self.assertEqual(syntax.returncode, 0, msg=syntax.stderr)

        dry = subprocess.run(
            [bash_bin, script_rel, "--dry-run", "--interval", "5"],
            cwd=str(root),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(dry.returncode, 0, msg=dry.stderr)
        self.assertIn("ndr-r2-exporter.service", dry.stdout)
        self.assertIn("ndr-r2-exporter.timer", dry.stdout)
        self.assertIn("flock -n", dry.stdout)


if __name__ == "__main__":
    unittest.main()

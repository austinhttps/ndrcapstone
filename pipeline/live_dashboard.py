#!/usr/bin/env python3
"""
Lightweight Live NDR Attack Dashboard.

Reads live or sample Cowrie JSON and Zeek conn.log/ssh.log files, correlates
encrypted flow metadata with Cowrie ground-truth labels, serves static web
assets + `/api/live` locally, and supports sanitized JSON snapshot export.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import pandas as pd

# Allow running both as `python pipeline/live_dashboard.py` and imported in tests
_PIPELINE_DIR = Path(__file__).resolve().parent
if str(_PIPELINE_DIR) not in sys.path:
    sys.path.insert(0, str(_PIPELINE_DIR))

from correlate_logs import correlate_flows, load_cowrie_records, load_zeek_records  # noqa: E402

WEB_DIR = Path(__file__).resolve().parent.parent / "web"

CANONICAL_CLASSES = (
    "Scanner",
    "Automated_BruteForce",
    "Interactive_Exploiter",
)

DOMINANT_CLASS_PRIORITY = (
    "Interactive_Exploiter",
    "Automated_BruteForce",
    "Scanner",
)

MITRE_TECHNIQUE_MAP = {
    "Scanner": "T1595 (Active Scanning)",
    "Automated_BruteForce": "T1110 (Brute Force)",
    "Interactive_Exploiter": "T1059 (Command & Scripting Interpreter)",
}

ZEEK_CONN_STATE_DESCRIPTIONS = {
    "SF": "Normal establishment & termination",
    "S0": "Connection attempt seen, no reply",
    "REJ": "Connection attempt rejected",
    "RSTO": "Originator aborted (RST)",
    "RSTR": "Responder sent RST",
    "RSTOS0": "Originator sent SYN then RST",
    "RSTRH": "Responder sent SYN-ACK then RST",
    "SH": "Originator sent SYN then FIN",
    "SHR": "Responder sent SYN-ACK then FIN",
    "S1": "Established, not terminated",
    "S2": "Established, originator closed",
    "S3": "Established, responder closed",
    "OTH": "No SYN seen (mid-stream)",
}

STATIC_CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
}


def _safe_finite_float(val: Any, default: float = 0.0, ndigits: int | None = None) -> float:
    """Return a finite float (optionally rounded), falling back to default on NaN/Inf."""
    try:
        if pd.isna(val):
            return default
        num = float(val)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(num):
        return default
    return round(num, ndigits) if ndigits is not None else num


def _safe_finite_int(val: Any, default: int = 0) -> int:
    """Return a finite int, falling back to default on NaN/Inf or invalid values."""
    try:
        if pd.isna(val):
            return default
        num = float(val)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(num):
        return default
    return int(num)


def _clean_str(val: Any, default: str) -> str:
    """Convert value to stripped string, falling back to default when empty/NaN."""
    try:
        if pd.isna(val):
            return default
    except (TypeError, ValueError):
        pass
    if val is None:
        return default
    text = str(val).strip()
    return text if text else default


def _format_utc_iso(ts: pd.Timestamp | datetime) -> str:
    """Format a timestamp as UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`)."""
    if isinstance(ts, pd.Timestamp):
        dt = ts.tz_convert("UTC").to_pydatetime() if ts.tzinfo is not None else ts.tz_localize("UTC").to_pydatetime()
    else:
        dt = ts.astimezone(timezone.utc) if ts.tzinfo is not None else ts.replace(tzinfo=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _build_source_info(
    cowrie_path: Path,
    zeek_path: Path,
    cowrie_active: bool,
    zeek_active: bool,
    updated_utc: str,
    last_flow_utc: str | None,
) -> dict[str, Any]:
    """Build sanitized sensor metadata without exposing raw filesystem paths."""
    is_sample = (
        "sample_data" in cowrie_path.parts
        or "sample_data" in zeek_path.parts
        or cowrie_path.name.startswith("mock_")
        or zeek_path.name.startswith("mock_")
    )
    mode = "sample" if is_sample else "live"
    if mode == "sample":
        sensor_status = "Simulated Sensor Stream (Sample Dataset — Encrypted Metadata Only)"
    elif cowrie_active and zeek_active:
        sensor_status = "Cowrie + Zeek Dual-Sensor Active (Encrypted Metadata Only)"
    else:
        sensor_status = "Sensor Telemetry Awaiting Correlated Logs (Encrypted Metadata Only)"

    return {
        "sensor_status": sensor_status,
        "mode": mode,
        "cowrie_active": bool(cowrie_active),
        "zeek_active": bool(zeek_active),
        "updated_utc": updated_utc,
        "last_flow_utc": last_flow_utc,
    }


def _build_timeline(df: pd.DataFrame, valid_ts: pd.Series) -> dict[str, Any]:
    """Aggregate correlated flows into contiguous hourly (<=48h) or daily (>48h) UTC buckets."""
    if df.empty or valid_ts.empty:
        return {"granularity": "hour", "buckets": []}

    ts_min = valid_ts.min()
    ts_max = valid_ts.max()
    span_hours = (ts_max - ts_min).total_seconds() / 3600.0

    if span_hours > 48.0:
        granularity = "day"
        freq = "D"
        iso_fmt = "%Y-%m-%dT00:00:00Z"
        label_fmt = "%b %d"
    else:
        granularity = "hour"
        freq = "h"
        iso_fmt = "%Y-%m-%dT%H:00:00Z"
        label_fmt = "%b %d %H:00"

    start_bucket = ts_min.floor(freq)
    end_bucket = ts_max.floor(freq)
    bucket_range = pd.date_range(start=start_bucket, end=end_bucket, freq=freq)

    floored_keys = valid_ts.dt.floor(freq).dt.strftime(iso_fmt)
    labels = df.loc[valid_ts.index, "label"].fillna("").astype(str)

    counts_by_key: dict[str, dict[str, int]] = {}
    for bucket_key, label in zip(floored_keys, labels):
        if label not in CANONICAL_CLASSES:
            continue
        bucket_counts = counts_by_key.setdefault(
            bucket_key,
            {cls: 0 for cls in CANONICAL_CLASSES},
        )
        bucket_counts[label] += 1

    buckets: list[dict[str, Any]] = []
    for bucket_ts in bucket_range:
        bucket_key = bucket_ts.strftime(iso_fmt)
        counts = counts_by_key.get(bucket_key)
        scanner = counts["Scanner"] if counts else 0
        brute = counts["Automated_BruteForce"] if counts else 0
        exploit = counts["Interactive_Exploiter"] if counts else 0
        buckets.append(
            {
                "bucket_utc": bucket_key,
                "label": bucket_ts.strftime(label_fmt),
                "total": scanner + brute + exploit,
                "Scanner": scanner,
                "Automated_BruteForce": brute,
                "Interactive_Exploiter": exploit,
            }
        )

    return {"granularity": granularity, "buckets": buckets}


def _build_class_profiles(df: pd.DataFrame) -> list[dict[str, Any]]:
    """Compute per-class median encrypted metadata fingerprints in canonical class order."""
    profiles: list[dict[str, Any]] = []
    for cls in CANONICAL_CLASSES:
        if df.empty:
            sub = df
        else:
            sub = df[df["label"] == cls]
        count = int(len(sub))
        if count == 0:
            profiles.append(
                {
                    "label": cls,
                    "mitre_technique": MITRE_TECHNIQUE_MAP[cls],
                    "count": 0,
                    "median_duration_s": 0.0,
                    "median_orig_pkt_rate": 0.0,
                    "median_byte_asymmetry": 0.0,
                    "median_bytes_per_packet": 0.0,
                }
            )
            continue

        dur_med = pd.to_numeric(sub["duration"], errors="coerce").median() if "duration" in sub.columns else 0.0
        rate_med = pd.to_numeric(sub["orig_pkt_rate"], errors="coerce").median() if "orig_pkt_rate" in sub.columns else 0.0
        asym_med = pd.to_numeric(sub["byte_asymmetry"], errors="coerce").median() if "byte_asymmetry" in sub.columns else 0.0
        bpp_med = pd.to_numeric(sub["bytes_per_packet"], errors="coerce").median() if "bytes_per_packet" in sub.columns else 0.0

        profiles.append(
            {
                "label": cls,
                "mitre_technique": MITRE_TECHNIQUE_MAP[cls],
                "count": count,
                "median_duration_s": _safe_finite_float(dur_med, 0.0, 4),
                "median_orig_pkt_rate": _safe_finite_float(rate_med, 0.0, 4),
                "median_byte_asymmetry": _safe_finite_float(asym_med, 0.0, 4),
                "median_bytes_per_packet": _safe_finite_float(bpp_med, 0.0, 4),
            }
        )
    return profiles


def _build_conn_states(df: pd.DataFrame, total_flows: int) -> list[dict[str, Any]]:
    """Aggregate Zeek connection state counts, percentages, and descriptions."""
    if df.empty:
        return []
    raw_series = df["conn_state"] if "conn_state" in df.columns else pd.Series(["unknown"] * len(df))
    counts = raw_series.fillna("unknown").astype(str).value_counts().to_dict()
    sorted_states = sorted(counts.items(), key=lambda item: (-int(item[1]), str(item[0])))
    results: list[dict[str, Any]] = []
    for state, cnt in sorted_states:
        count_int = int(cnt)
        pct = round((count_int / total_flows) * 100.0, 2) if total_flows > 0 else 0.0
        results.append(
            {
                "state": str(state),
                "count": count_int,
                "pct": pct,
                "description": ZEEK_CONN_STATE_DESCRIPTIONS.get(str(state), "Other / Unclassified state"),
            }
        )
    return results


def _build_top_asns(df: pd.DataFrame) -> list[dict[str, Any]]:
    """Return top 8 attacking ASNs sorted descending by count, then ascending by ASN."""
    if df.empty:
        return []
    raw_series = df["asn"] if "asn" in df.columns else pd.Series(["Unknown"] * len(df))
    counts = raw_series.fillna("Unknown").astype(str).value_counts().to_dict()
    sorted_asns = sorted(counts.items(), key=lambda item: (-int(item[1]), str(item[0])))[:8]
    return [{"asn": str(asn), "count": int(cnt)} for asn, cnt in sorted_asns]


def _build_top_hassh(df: pd.DataFrame) -> list[dict[str, Any]]:
    """Return top 8 client HASSH fingerprints with per-class mix and dominant class."""
    if df.empty:
        return []

    hassh_series = df["hassh"].fillna("unknown").astype(str)
    label_series = df["label"].fillna("").astype(str)

    totals: dict[str, int] = {}
    grouped: dict[str, dict[str, int]] = {}
    for hassh, label in zip(hassh_series, label_series):
        totals[hassh] = totals.get(hassh, 0) + 1
        cls_map = grouped.setdefault(hassh, {cls: 0 for cls in CANONICAL_CLASSES})
        if label in cls_map:
            cls_map[label] += 1

    sorted_hassh = sorted(totals.items(), key=lambda item: (-item[1], item[0]))[:8]
    results: list[dict[str, Any]] = []
    for hassh, total_count in sorted_hassh:
        cls_counts = grouped[hassh]
        dominant_class = max(DOMINANT_CLASS_PRIORITY, key=lambda cls: cls_counts[cls])
        results.append(
            {
                "hassh": hassh,
                "count": int(total_count),
                "dominant_class": dominant_class,
                "class_counts": {cls: int(cls_counts[cls]) for cls in CANONICAL_CLASSES},
            }
        )
    return results


def _build_activity_24h(df: pd.DataFrame, valid_ts: pd.Series, now_utc: datetime) -> dict[str, Any]:
    """Compute 24h flow counts and delta against the preceding 24h window."""
    empty_result = {
        "total": 0,
        "prev_24h_total": 0,
        "delta_vs_prev_24h": 0,
        "class_counts": {cls: 0 for cls in CANONICAL_CLASSES},
        "unique_ips": 0,
        "unique_hassh": 0,
    }
    if df.empty or valid_ts.empty:
        return empty_result

    now_ts = pd.Timestamp(now_utc)
    if now_ts.tzinfo is None:
        now_ts = now_ts.tz_localize("UTC")
    else:
        now_ts = now_ts.tz_convert("UTC")

    cutoff_24h = now_ts - pd.Timedelta(hours=24)
    cutoff_48h = now_ts - pd.Timedelta(hours=48)

    recent_mask = (valid_ts > cutoff_24h) & (valid_ts <= now_ts)
    prev_mask = (valid_ts > cutoff_48h) & (valid_ts <= cutoff_24h)

    recent_df = df.loc[valid_ts.index[recent_mask]]
    prev_24h_total = int(prev_mask.sum())
    total = int(len(recent_df))

    counts = recent_df["label"].value_counts().to_dict() if not recent_df.empty else {}
    return {
        "total": total,
        "prev_24h_total": prev_24h_total,
        "delta_vs_prev_24h": total - prev_24h_total,
        "class_counts": {cls: int(counts.get(cls, 0)) for cls in CANONICAL_CLASSES},
        "unique_ips": int(recent_df["src_ip_hash"].nunique()) if not recent_df.empty else 0,
        "unique_hassh": int(recent_df["hassh"].nunique()) if not recent_df.empty else 0,
    }


def build_dashboard_payload(
    cowrie_path: Path,
    zeek_path: Path,
    limit: int = 50,
    enable_geoip: bool = True,
) -> dict[str, Any]:
    """Correlate current Cowrie and Zeek logs into a JSON-serializable dashboard payload."""
    if cowrie_path.exists():
        try:
            cowrie_events = load_cowrie_records(cowrie_path)
        except FileNotFoundError:
            cowrie_events = []
    else:
        cowrie_events = []

    if zeek_path.exists():
        try:
            conn_records, ssh_records = load_zeek_records(zeek_path, None)
        except FileNotFoundError:
            conn_records, ssh_records = [], []
    else:
        conn_records = []
        ssh_records = []

    cowrie_active = len(cowrie_events) > 0
    zeek_active = len(conn_records) > 0

    df = correlate_flows(
        cowrie_events=cowrie_events,
        conn_records=conn_records,
        ssh_records=ssh_records,
        enable_geoip=enable_geoip,
    )

    now_utc = datetime.now(timezone.utc)
    updated_utc = _format_utc_iso(now_utc)

    if df.empty:
        valid_ts = pd.Series(dtype="datetime64[ns, UTC]")
        last_flow_utc = None
        source_info = _build_source_info(
            cowrie_path=cowrie_path,
            zeek_path=zeek_path,
            cowrie_active=cowrie_active,
            zeek_active=zeek_active,
            updated_utc=updated_utc,
            last_flow_utc=last_flow_utc,
        )
        return {
            "total_flows": 0,
            "unique_ips": 0,
            "unique_hassh": 0,
            "class_counts": {cls: 0 for cls in CANONICAL_CLASSES},
            "timeline": {"granularity": "hour", "buckets": []},
            "class_profiles": _build_class_profiles(df),
            "conn_states": [],
            "top_asns": [],
            "top_hassh": [],
            "top_countries": [],
            "activity_24h": _build_activity_24h(df, valid_ts, now_utc),
            "recent_flows": [],
            "source_info": source_info,
        }

    parsed_ts = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
    valid_ts = parsed_ts.dropna()
    last_flow_utc = _format_utc_iso(valid_ts.max()) if not valid_ts.empty else None

    total_flows = int(len(df))
    counts = df["label"].value_counts().to_dict()
    class_counts = {cls: int(counts.get(cls, 0)) for cls in CANONICAL_CLASSES}

    country_counts = df["country"].fillna("Unknown").astype(str).value_counts().to_dict()
    sorted_countries = sorted(country_counts.items(), key=lambda item: (-int(item[1]), str(item[0])))[:8]
    top_countries = [{"country": str(k), "count": int(v)} for k, v in sorted_countries]

    recent_df = df.sort_values(by="timestamp", ascending=False).head(max(0, int(limit)))
    recent_flows: list[dict[str, Any]] = []
    for _, row in recent_df.iterrows():
        ts_str = _clean_str(row.get("timestamp"), "")
        label = _clean_str(row.get("label"), "Unknown")
        country = _clean_str(row.get("country"), "Unknown")
        city = _clean_str(row.get("city"), "-")
        location = f"{country} ({city})" if city and city != "-" else country
        recent_flows.append(
            {
                "ts": ts_str,
                "src_ip_hash_short": _clean_str(row.get("src_ip_hash"), "")[:12] + "...",
                "location": location,
                "asn": _clean_str(row.get("asn"), "Unknown"),
                "label": label,
                "mitre_technique": MITRE_TECHNIQUE_MAP.get(label, "Unknown"),
                "conn_state": _clean_str(row.get("conn_state"), "unknown"),
                "hassh": _clean_str(row.get("hassh"), "unknown"),
                "duration": _safe_finite_float(row.get("duration"), 0.0),
                "orig_pkts": _safe_finite_int(row.get("orig_pkts"), 0),
                "resp_pkts": _safe_finite_int(row.get("resp_pkts"), 0),
                "orig_bytes": _safe_finite_int(row.get("orig_bytes"), 0),
                "resp_bytes": _safe_finite_int(row.get("resp_bytes"), 0),
            }
        )

    source_info = _build_source_info(
        cowrie_path=cowrie_path,
        zeek_path=zeek_path,
        cowrie_active=cowrie_active,
        zeek_active=zeek_active,
        updated_utc=updated_utc,
        last_flow_utc=last_flow_utc,
    )

    return {
        "total_flows": total_flows,
        "unique_ips": int(df["src_ip_hash"].nunique()),
        "unique_hassh": int(df["hassh"].nunique()),
        "class_counts": class_counts,
        "timeline": _build_timeline(df, valid_ts),
        "class_profiles": _build_class_profiles(df),
        "conn_states": _build_conn_states(df, total_flows),
        "top_asns": _build_top_asns(df),
        "top_hassh": _build_top_hassh(df),
        "top_countries": top_countries,
        "activity_24h": _build_activity_24h(df, valid_ts, now_utc),
        "recent_flows": recent_flows,
        "source_info": source_info,
    }


def _path_signature(path: Path) -> tuple[tuple[str, int, int], ...]:
    """Return a lightweight (name, mtime_ns, size) signature for a file or directory."""
    if not path.exists():
        return ()
    if path.is_file():
        st = path.stat()
        return ((str(path), st.st_mtime_ns, st.st_size),)
    entries: list[tuple[str, int, int]] = []
    for p in sorted(path.rglob("*")):
        if p.is_file():
            st = p.stat()
            entries.append((str(p), st.st_mtime_ns, st.st_size))
    return tuple(entries)


def create_handler(
    cowrie_path: Path,
    zeek_path: Path,
    refresh_seconds: int,
    limit: int = 50,
    enable_geoip: bool = True,
) -> type[BaseHTTPRequestHandler]:
    """Create an HTTP request handler bound to the given log paths."""
    cache_lock = threading.Lock()
    cache_state: dict[str, Any] = {"sig": None, "body": b""}

    class DashboardHandler(BaseHTTPRequestHandler):
        def _send_bytes(self, body: bytes, content_type: str, cache_control: str | None = None) -> None:
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            if cache_control:
                self.send_header("Cache-Control", cache_control)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            req_path = urlparse(self.path).path

            if req_path == "/api/live":
                sig = (_path_signature(cowrie_path), _path_signature(zeek_path), limit, enable_geoip)
                with cache_lock:
                    if cache_state["sig"] != sig:
                        payload = build_dashboard_payload(
                            cowrie_path,
                            zeek_path,
                            limit=limit,
                            enable_geoip=enable_geoip,
                        )
                        cache_state["body"] = json.dumps(payload, allow_nan=False).encode("utf-8")
                        cache_state["sig"] = sig
                    body = cache_state["body"]
                self._send_bytes(body, "application/json; charset=utf-8", cache_control="no-store")
                return

            if req_path == "/config.json":
                config_body = json.dumps(
                    {
                        "telemetryUrl": "/api/live",
                        "refreshSeconds": refresh_seconds,
                        "mode": "local",
                    },
                    allow_nan=False,
                ).encode("utf-8")
                self._send_bytes(config_body, "application/json; charset=utf-8", cache_control="no-store")
                return

            web_root = WEB_DIR.resolve()
            if req_path in ("/", "/index.html"):
                rel_path = "index.html"
            else:
                rel_path = req_path.lstrip("/")

            if not rel_path:
                self.send_error(404, "Not Found")
                return

            try:
                target = (WEB_DIR / rel_path).resolve()
            except OSError:
                self.send_error(404, "Not Found")
                return

            if not target.is_relative_to(web_root) or not target.is_file():
                self.send_error(404, "Not Found")
                return

            content_type = STATIC_CONTENT_TYPES.get(target.suffix.lower())
            if content_type is None:
                self.send_error(404, "Not Found")
                return

            self._send_bytes(target.read_bytes(), content_type)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    return DashboardHandler


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Serve a live NDR attack telemetry dashboard.")
    parser.add_argument(
        "--cowrie",
        type=Path,
        default=Path("sample_data/mock_cowrie.json"),
        help="Path to Cowrie JSON log (default: sample_data/mock_cowrie.json)",
    )
    parser.add_argument(
        "--zeek",
        type=Path,
        default=Path("sample_data/mock_conn.log"),
        help="Path to Zeek conn.log (default: sample_data/mock_conn.log)",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8501, help="Bind port (default: 8501)")
    parser.add_argument("--refresh", type=int, default=3, help="UI poll interval in seconds (default: 3)")
    parser.add_argument(
        "--export-json",
        type=Path,
        default=None,
        help="Write sanitized telemetry JSON snapshot to PATH and exit without starting HTTP server",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=50,
        help="Max flows in recent_flows (default: 50)",
    )
    parser.add_argument(
        "--no-geoip",
        action="store_true",
        help="Skip external GeoIP lookups (use cached entries or Unknown)",
    )
    parser.add_argument(
        "--pretty",
        action="store_true",
        help="Pretty-print --export-json output with 2-space indentation",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    enable_geoip = not args.no_geoip

    if args.export_json is not None:
        payload = build_dashboard_payload(
            args.cowrie,
            args.zeek,
            limit=args.limit,
            enable_geoip=enable_geoip,
        )
        serialized = json.dumps(
            payload,
            indent=2 if args.pretty else None,
            allow_nan=False,
        )
        args.export_json.parent.mkdir(parents=True, exist_ok=True)
        args.export_json.write_text(serialized + "\n", encoding="utf-8")
        print(f"Exported telemetry snapshot ({payload['total_flows']} flows) -> {args.export_json}")
        return

    handler = create_handler(
        args.cowrie,
        args.zeek,
        max(1, args.refresh),
        limit=args.limit,
        enable_geoip=enable_geoip,
    )
    server = ThreadingHTTPServer((args.host, args.port), handler)
    print(f"NDR Live Dashboard listening on http://{args.host}:{args.port}")
    print(f"Monitoring Cowrie={args.cowrie} Zeek={args.zeek}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down live dashboard.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

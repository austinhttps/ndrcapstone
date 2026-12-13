#!/usr/bin/env python3
"""
Lightweight, Stdlib-Only EC2-to-Cloudflare-R2 Telemetry Exporter.

Reads Cowrie JSON and Zeek conn/ssh logs strictly read-only using only Python's
standard library (no pandas, no boto3, no external dependencies), correlates
encrypted flow metadata with Cowrie ground-truth labels using the exact same
schema and metrics as `pipeline/live_dashboard.py`, and optionally uploads the
sanitized `live.json` snapshot directly to Cloudflare R2 via AWS SigV4 HTTPS PUT.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import hmac
import ipaddress
import json
import math
import os
import statistics
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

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

DEFAULT_COWRIE_PATH = Path("/home/cowrie/cowrie/var/log/cowrie")
DEFAULT_ZEEK_PATH = Path("/opt/zeek/logs")
DEFAULT_GEOIP_CACHE = Path.home() / ".cache" / "ndr" / "geoip_cache.json"


def parse_timestamp(value: Any) -> float | None:
    """Convert ISO-8601 string or epoch float/int to UTC Unix epoch seconds."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        num = float(value)
        return num if math.isfinite(num) else None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            num = float(text)
            return num if math.isfinite(num) else None
        except ValueError:
            pass
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    return None


def _parse_iso_datetime(value: Any) -> datetime | None:
    """Parse an ISO-8601 string or epoch into a timezone-aware UTC datetime."""
    ts = parse_timestamp(value)
    if ts is None:
        return None
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def _safe_float(value: Any, default: float = 0.0) -> float:
    """Safely parse numeric value, handling None, NaN/Inf, or Zeek '-' sentinel."""
    if value is None or value == "" or value == "-":
        return default
    try:
        num = float(value)
    except (TypeError, ValueError):
        return default
    return num if math.isfinite(num) else default


def _safe_int(value: Any, default: int = 0) -> int:
    """Safely parse integer value, handling None, NaN/Inf, or Zeek '-' sentinel."""
    if value is None or value == "" or value == "-":
        return default
    try:
        num = float(value)
    except (TypeError, ValueError):
        return default
    return int(num) if math.isfinite(num) else default


def _safe_finite_float(val: Any, default: float = 0.0, ndigits: int | None = None) -> float:
    """Return a finite float (optionally rounded), falling back to default on NaN/Inf."""
    if val is None or val == "":
        return default
    try:
        num = float(val)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(num):
        return default
    return round(num, ndigits) if ndigits is not None else num


def _clean_str(val: Any, default: str) -> str:
    """Convert value to stripped string, falling back to default when empty/None."""
    if val is None:
        return default
    if isinstance(val, float) and math.isnan(val):
        return default
    text = str(val).strip()
    return text if text else default


def _format_utc_iso(dt: datetime) -> str:
    """Format a datetime as UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`)."""
    utc_dt = dt.astimezone(timezone.utc) if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def hash_ip(ip: str) -> str:
    """Return deterministic SHA-256 hex digest of an IP address for anonymization."""
    return hashlib.sha256(ip.encode("utf-8")).hexdigest()


def _load_geoip_cache(cache_path: Path) -> dict[str, dict[str, str]]:
    if not cache_path.exists():
        return {}
    try:
        with cache_path.open("rt", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _save_geoip_cache(cache_path: Path, cache: dict[str, dict[str, str]]) -> None:
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = cache_path.with_name(f".{cache_path.name}.{os.getpid()}.tmp")
        tmp_path.write_text(json.dumps(cache, indent=2), encoding="utf-8")
        os.replace(tmp_path, cache_path)
    except OSError:
        pass


def lookup_geoip_batch(
    ips: list[str],
    cache_path: Path = DEFAULT_GEOIP_CACHE,
    timeout: float = 2.5,
) -> dict[str, dict[str, str]]:
    """Resolve country, city, and ASN for unique IPs, caching results by SHA-256 hash."""
    cache = _load_geoip_cache(cache_path)
    results: dict[str, dict[str, str]] = {}
    to_query: list[str] = []

    for ip in dict.fromkeys(ips):
        ip_h = hash_ip(ip)
        if ip_h in cache:
            results[ip] = cache[ip_h]
            continue
        try:
            addr = ipaddress.ip_address(ip)
            if addr.is_private or addr.is_loopback or addr.is_reserved or addr.is_multicast:
                info = {"country": "Private/Local", "city": "-", "asn": "Local"}
                results[ip] = info
                cache[ip_h] = info
                continue
        except ValueError:
            results[ip] = {"country": "Unknown", "city": "-", "asn": "Unknown"}
            continue
        to_query.append(ip)

    for i in range(0, len(to_query), 100):
        batch = to_query[i : i + 100]
        payload = json.dumps(
            [{"query": ip, "fields": "status,country,countryCode,city,as,query"} for ip in batch]
        ).encode("utf-8")
        req = urllib.request.Request(
            "http://ip-api.com/batch",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                items = json.loads(resp.read().decode("utf-8"))
            if isinstance(items, list):
                for item in items:
                    q_ip = str(item.get("query", ""))
                    if not q_ip:
                        continue
                    if item.get("status") == "success":
                        country = str(item.get("countryCode") or item.get("country") or "Unknown")
                        city = str(item.get("city") or "-")
                        asn = str(item.get("as") or "Unknown")
                        info = {"country": country, "city": city, "asn": asn}
                    else:
                        info = {"country": "Unknown", "city": "-", "asn": "Unknown"}
                    results[q_ip] = info
                    cache[hash_ip(q_ip)] = info
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
            for q_ip in batch:
                results.setdefault(q_ip, {"country": "Unknown", "city": "-", "asn": "Unknown"})

    if to_query:
        _save_geoip_cache(cache_path, cache)
    return results


def load_json_lines(path: Path) -> list[dict[str, Any]]:
    """Read NDJSON (or JSON array) strictly read-only from plain or .gz log files.

    Gracefully skips malformed or truncated trailing lines that can occur while
    Cowrie or Zeek is actively appending to a live log file.
    """
    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {path}")

    if path.suffix == ".gz":
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
            text = fh.read().strip()
    else:
        with path.open("rt", encoding="utf-8", errors="replace") as fh:
            text = fh.read().strip()

    if not text:
        return []

    if text.startswith("["):
        try:
            data = json.loads(text)
            return [row for row in data if isinstance(row, dict)]
        except json.JSONDecodeError as exc:
            print(f"WARNING: Skipping malformed JSON array in {path}: {exc}", file=sys.stderr)
            return []

    records: list[dict[str, Any]] = []
    skipped = 0
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            skipped += 1
            continue
        if isinstance(obj, dict):
            records.append(obj)
    if skipped:
        print(f"WARNING: Skipped {skipped} malformed/partial JSON line(s) in {path}", file=sys.stderr)
    return records


def _dedupe_by_uid(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate Zeek records by uid while preserving order."""
    seen: set[str] = set()
    unique: list[dict[str, Any]] = []
    for rec in records:
        uid = rec.get("uid")
        key = str(uid) if uid else None
        if key is not None:
            if key in seen:
                continue
            seen.add(key)
        unique.append(rec)
    return unique


def resolve_zeek_paths(zeek_path: Path, ssh_path: Path | None) -> tuple[Path, Path | None]:
    """Resolve Zeek conn.log and optional ssh.log paths from file or directory."""
    if zeek_path.is_dir():
        conn_candidates = [zeek_path / "conn.log", zeek_path / "mock_conn.log"]
        conn_file = next((p for p in conn_candidates if p.exists()), None)
        if conn_file is None:
            raise FileNotFoundError(f"No conn.log or mock_conn.log found in directory: {zeek_path}")
    else:
        if not zeek_path.exists():
            raise FileNotFoundError(f"Zeek log file not found: {zeek_path}")
        conn_file = zeek_path

    if ssh_path is not None:
        if not ssh_path.exists():
            raise FileNotFoundError(f"Zeek ssh.log not found: {ssh_path}")
        return conn_file, ssh_path

    parent = conn_file.parent
    ssh_candidates = [parent / "ssh.log", parent / "mock_ssh.log"]
    detected_ssh = next((p for p in ssh_candidates if p.exists()), None)
    return conn_file, detected_ssh


def load_cowrie_records(cowrie_path: Path) -> list[dict[str, Any]]:
    """Load Cowrie events from a single file or all cowrie.json* files in a directory."""
    if cowrie_path.is_dir():
        files = sorted(
            p for p in cowrie_path.iterdir()
            if p.is_file() and (p.name == "mock_cowrie.json" or p.name.startswith("cowrie.json"))
        )
        if not files:
            raise FileNotFoundError(f"No Cowrie JSON logs found in directory: {cowrie_path}")
        events: list[dict[str, Any]] = []
        for f in files:
            events.extend(load_json_lines(f))
        return events
    return load_json_lines(cowrie_path)


def load_zeek_records(
    zeek_path: Path, ssh_path: Path | None = None
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Load Zeek conn and ssh records from a single file or a directory (including .log.gz archives)."""
    if zeek_path.is_dir():
        conn_files = sorted(
            p for p in zeek_path.rglob("*")
            if p.is_file() and (
                p.name == "mock_conn.log"
                or p.name == "conn.log"
                or (p.name.startswith("conn.") and (p.name.endswith(".log") or p.name.endswith(".log.gz")))
            )
        )
        if not conn_files:
            raise FileNotFoundError(f"No Zeek conn logs found in directory: {zeek_path}")
        conn_records: list[dict[str, Any]] = []
        for f in conn_files:
            conn_records.extend(load_json_lines(f))

        if ssh_path is not None:
            ssh_files = [ssh_path]
        else:
            ssh_files = sorted(
                p for p in zeek_path.rglob("*")
                if p.is_file() and (
                    p.name == "mock_ssh.log"
                    or p.name == "ssh.log"
                    or (p.name.startswith("ssh.") and (p.name.endswith(".log") or p.name.endswith(".log.gz")))
                )
            )
        ssh_records: list[dict[str, Any]] = []
        for f in ssh_files:
            ssh_records.extend(load_json_lines(f))

        return _dedupe_by_uid(conn_records), _dedupe_by_uid(ssh_records)

    conn_file, ssh_file = resolve_zeek_paths(zeek_path, ssh_path)
    conn_records = load_json_lines(conn_file)
    ssh_records = load_json_lines(ssh_file) if ssh_file is not None else []
    return conn_records, ssh_records


def build_cowrie_sessions(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Aggregate Cowrie events by session ID and assign ground-truth labels."""
    sessions: dict[str, dict[str, Any]] = {}

    for ev in events:
        session_id = ev.get("session")
        src_ip = ev.get("src_ip")
        ts = parse_timestamp(ev.get("timestamp"))
        event_id = ev.get("eventid", "")

        if not session_id or not src_ip or ts is None:
            continue

        entry = sessions.setdefault(
            str(session_id),
            {
                "session": str(session_id),
                "src_ip": str(src_ip),
                "start_ts": ts,
                "has_connect": False,
                "login_failed": 0,
                "login_success": 0,
                "command_input": 0,
            },
        )

        if event_id == "cowrie.session.connect":
            entry["start_ts"] = ts
            entry["has_connect"] = True
        elif not entry["has_connect"] and ts < entry["start_ts"]:
            entry["start_ts"] = ts

        if event_id == "cowrie.login.failed":
            entry["login_failed"] += 1
        elif event_id == "cowrie.login.success":
            entry["login_success"] += 1
        elif event_id == "cowrie.command.input":
            entry["command_input"] += 1

    labeled_sessions: list[dict[str, Any]] = []
    for entry in sessions.values():
        if entry["login_success"] > 0 and entry["command_input"] > 0:
            label = "Interactive_Exploiter"
        elif entry["login_failed"] > 0 or entry["login_success"] > 0:
            label = "Automated_BruteForce"
        else:
            label = "Scanner"

        labeled_sessions.append(
            {
                "session": entry["session"],
                "src_ip": entry["src_ip"],
                "start_ts": entry["start_ts"],
                "label": label,
            }
        )

    return labeled_sessions


def build_hassh_lookup(ssh_records: list[dict[str, Any]]) -> dict[str, str]:
    """Map Zeek connection UID to client HASSH fingerprint from ssh.log."""
    lookup: dict[str, str] = {}
    for rec in ssh_records:
        uid = rec.get("uid")
        hassh = rec.get("hassh")
        if uid and hassh:
            lookup[str(uid)] = str(hassh)
    return lookup


def correlate_flows_stdlib(
    cowrie_events: list[dict[str, Any]],
    conn_records: list[dict[str, Any]],
    ssh_records: list[dict[str, Any]],
    window_seconds: float = 5.0,
    enable_geoip: bool = False,
    geoip_cache_path: Path = DEFAULT_GEOIP_CACHE,
) -> list[dict[str, Any]]:
    """Match Zeek flows with Cowrie sessions and engineer metadata features without pandas."""
    sessions = build_cowrie_sessions(cowrie_events)
    hassh_by_uid = build_hassh_lookup(ssh_records)

    parsed_flows: list[dict[str, Any]] = []
    for idx, rec in enumerate(conn_records):
        src_ip = rec.get("id.orig_h")
        ts = parse_timestamp(rec.get("ts"))
        uid = rec.get("uid")
        if not src_ip or ts is None or not uid:
            continue
        parsed_flows.append(
            {
                "flow_idx": idx,
                "uid": str(uid),
                "src_ip": str(src_ip),
                "ts": ts,
                "raw": rec,
            }
        )

    sessions_by_ip: dict[str, list[dict[str, Any]]] = {}
    for s in sessions:
        sessions_by_ip.setdefault(s["src_ip"], []).append(s)

    candidates: list[tuple[float, int, str]] = []
    session_by_id = {s["session"]: s for s in sessions}
    for flow in parsed_flows:
        for sess in sessions_by_ip.get(flow["src_ip"], []):
            delta = abs(flow["ts"] - sess["start_ts"])
            if delta <= window_seconds:
                candidates.append((delta, flow["flow_idx"], sess["session"]))

    candidates.sort(key=lambda item: item[0])

    matched_flows: set[int] = set()
    matched_sessions: set[str] = set()
    matched_pairs: list[tuple[dict[str, Any], dict[str, Any]]] = []
    flow_by_idx = {f["flow_idx"]: f for f in parsed_flows}

    for _, flow_idx, sess_id in candidates:
        if flow_idx in matched_flows or sess_id in matched_sessions:
            continue
        matched_flows.add(flow_idx)
        matched_sessions.add(sess_id)
        matched_pairs.append((flow_by_idx[flow_idx], session_by_id[sess_id]))

    geo_by_ip: dict[str, dict[str, str]] = {}
    if enable_geoip and matched_pairs:
        geo_by_ip = lookup_geoip_batch(
            [flow["src_ip"] for flow, _ in matched_pairs],
            cache_path=geoip_cache_path,
        )

    rows: list[dict[str, Any]] = []
    for flow, sess in matched_pairs:
        raw = flow["raw"]
        geo = geo_by_ip.get(flow["src_ip"], {"country": "Unknown", "city": "-", "asn": "Unknown"})

        duration = _safe_float(raw.get("duration"))
        orig_bytes = _safe_int(raw.get("orig_bytes"))
        resp_bytes = _safe_int(raw.get("resp_bytes"))
        orig_pkts = _safe_int(raw.get("orig_pkts"))
        resp_pkts = _safe_int(raw.get("resp_pkts"))

        total_pkts = orig_pkts + resp_pkts
        bytes_per_packet = round((orig_bytes + resp_bytes) / total_pkts, 4) if total_pkts > 0 else 0.0
        pkt_ratio = round(orig_pkts / resp_pkts, 4) if resp_pkts > 0 else 0.0
        orig_pkt_rate = round(orig_pkts / max(duration, 0.001), 4) if orig_pkts > 0 else 0.0
        byte_asymmetry = round(orig_bytes / (resp_bytes + 1.0), 4)
        conn_state = str(raw.get("conn_state") or "unknown")
        hassh = hassh_by_uid.get(flow["uid"]) or str(raw.get("hassh") or "unknown")
        iso_ts = datetime.fromtimestamp(flow["ts"], tz=timezone.utc).isoformat()

        rows.append(
            {
                "uid": flow["uid"],
                "src_ip_hash": hash_ip(flow["src_ip"]),
                "country": geo["country"],
                "city": geo["city"],
                "asn": geo["asn"],
                "timestamp": iso_ts,
                "duration": duration,
                "orig_bytes": orig_bytes,
                "resp_bytes": resp_bytes,
                "orig_pkts": orig_pkts,
                "resp_pkts": resp_pkts,
                "bytes_per_packet": bytes_per_packet,
                "pkt_ratio": pkt_ratio,
                "orig_pkt_rate": orig_pkt_rate,
                "byte_asymmetry": byte_asymmetry,
                "conn_state": conn_state,
                "hassh": hassh,
                "label": sess["label"],
            }
        )

    rows.sort(key=lambda r: r["timestamp"])
    return rows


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


def _build_timeline(rows_with_dt: list[tuple[dict[str, Any], datetime]]) -> dict[str, Any]:
    """Aggregate correlated flows into contiguous hourly (<=48h) or daily (>48h) UTC buckets."""
    if not rows_with_dt:
        return {"granularity": "hour", "buckets": []}

    ts_values = [dt for _, dt in rows_with_dt]
    ts_min = min(ts_values)
    ts_max = max(ts_values)
    span_hours = (ts_max - ts_min).total_seconds() / 3600.0

    if span_hours > 48.0:
        granularity = "day"
        step = timedelta(days=1)
        iso_fmt = "%Y-%m-%dT00:00:00Z"
        label_fmt = "%b %d"
        start_bucket = ts_min.replace(hour=0, minute=0, second=0, microsecond=0)
        end_bucket = ts_max.replace(hour=0, minute=0, second=0, microsecond=0)
    else:
        granularity = "hour"
        step = timedelta(hours=1)
        iso_fmt = "%Y-%m-%dT%H:00:00Z"
        label_fmt = "%b %d %H:00"
        start_bucket = ts_min.replace(minute=0, second=0, microsecond=0)
        end_bucket = ts_max.replace(minute=0, second=0, microsecond=0)

    counts_by_key: dict[str, dict[str, int]] = {}
    for row, dt in rows_with_dt:
        label = _clean_str(row.get("label"), "")
        if label not in CANONICAL_CLASSES:
            continue
        bucket_key = dt.strftime(iso_fmt)
        bucket_counts = counts_by_key.setdefault(
            bucket_key,
            {cls: 0 for cls in CANONICAL_CLASSES},
        )
        bucket_counts[label] += 1

    buckets: list[dict[str, Any]] = []
    cur = start_bucket
    while cur <= end_bucket:
        bucket_key = cur.strftime(iso_fmt)
        counts = counts_by_key.get(bucket_key)
        scanner = counts["Scanner"] if counts else 0
        brute = counts["Automated_BruteForce"] if counts else 0
        exploit = counts["Interactive_Exploiter"] if counts else 0
        buckets.append(
            {
                "bucket_utc": bucket_key,
                "label": cur.strftime(label_fmt),
                "total": scanner + brute + exploit,
                "Scanner": scanner,
                "Automated_BruteForce": brute,
                "Interactive_Exploiter": exploit,
            }
        )
        cur += step

    return {"granularity": granularity, "buckets": buckets}


def _median_finite(values: list[Any]) -> float:
    nums: list[float] = []
    for val in values:
        if val is None or val == "":
            continue
        try:
            num = float(val)
        except (TypeError, ValueError):
            continue
        if math.isfinite(num):
            nums.append(num)
    if not nums:
        return 0.0
    return round(float(statistics.median(nums)), 4)


def _build_class_profiles(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Compute per-class median encrypted metadata fingerprints in canonical class order."""
    by_class: dict[str, list[dict[str, Any]]] = {cls: [] for cls in CANONICAL_CLASSES}
    for row in rows:
        cls = _clean_str(row.get("label"), "")
        if cls in by_class:
            by_class[cls].append(row)

    profiles: list[dict[str, Any]] = []
    for cls in CANONICAL_CLASSES:
        sub = by_class[cls]
        count = len(sub)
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

        profiles.append(
            {
                "label": cls,
                "mitre_technique": MITRE_TECHNIQUE_MAP[cls],
                "count": count,
                "median_duration_s": _median_finite([r.get("duration") for r in sub]),
                "median_orig_pkt_rate": _median_finite([r.get("orig_pkt_rate") for r in sub]),
                "median_byte_asymmetry": _median_finite([r.get("byte_asymmetry") for r in sub]),
                "median_bytes_per_packet": _median_finite([r.get("bytes_per_packet") for r in sub]),
            }
        )
    return profiles


def _build_conn_states(rows: list[dict[str, Any]], total_flows: int) -> list[dict[str, Any]]:
    """Aggregate Zeek connection state counts, percentages, and descriptions."""
    if not rows:
        return []
    counts: dict[str, int] = {}
    for row in rows:
        state = _clean_str(row.get("conn_state"), "unknown")
        counts[state] = counts.get(state, 0) + 1
    sorted_states = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    results: list[dict[str, Any]] = []
    for state, count_int in sorted_states:
        pct = round((count_int / total_flows) * 100.0, 2) if total_flows > 0 else 0.0
        results.append(
            {
                "state": state,
                "count": count_int,
                "pct": pct,
                "description": ZEEK_CONN_STATE_DESCRIPTIONS.get(state, "Other / Unclassified state"),
            }
        )
    return results


def _build_top_asns(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return top 8 attacking ASNs sorted descending by count, then ascending by ASN."""
    if not rows:
        return []
    counts: dict[str, int] = {}
    for row in rows:
        asn = _clean_str(row.get("asn"), "Unknown")
        counts[asn] = counts.get(asn, 0) + 1
    sorted_asns = sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:8]
    return [{"asn": asn, "count": cnt} for asn, cnt in sorted_asns]


def _build_top_hassh(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return top 8 client HASSH fingerprints with per-class mix and dominant class."""
    if not rows:
        return []

    totals: dict[str, int] = {}
    grouped: dict[str, dict[str, int]] = {}
    for row in rows:
        hassh = _clean_str(row.get("hassh"), "unknown")
        label = _clean_str(row.get("label"), "")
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


def _build_activity_24h(
    rows_with_dt: list[tuple[dict[str, Any], datetime]],
    now_utc: datetime,
) -> dict[str, Any]:
    """Compute 24h flow counts and delta against the preceding 24h window."""
    if not rows_with_dt:
        return {
            "total": 0,
            "prev_24h_total": 0,
            "delta_vs_prev_24h": 0,
            "class_counts": {cls: 0 for cls in CANONICAL_CLASSES},
            "unique_ips": 0,
            "unique_hassh": 0,
        }

    cutoff_24h = now_utc - timedelta(hours=24)
    cutoff_48h = now_utc - timedelta(hours=48)

    recent_rows: list[dict[str, Any]] = []
    prev_24h_total = 0
    for row, dt in rows_with_dt:
        if cutoff_24h < dt <= now_utc:
            recent_rows.append(row)
        elif cutoff_48h < dt <= cutoff_24h:
            prev_24h_total += 1

    class_counts = {cls: 0 for cls in CANONICAL_CLASSES}
    ips: set[str] = set()
    hasshes: set[str] = set()
    for row in recent_rows:
        cls = _clean_str(row.get("label"), "")
        if cls in class_counts:
            class_counts[cls] += 1
        ip_h = row.get("src_ip_hash")
        if ip_h is not None:
            ips.add(str(ip_h))
        hassh = row.get("hassh")
        if hassh is not None:
            hasshes.add(str(hassh))

    total = len(recent_rows)
    return {
        "total": total,
        "prev_24h_total": prev_24h_total,
        "delta_vs_prev_24h": total - prev_24h_total,
        "class_counts": class_counts,
        "unique_ips": len(ips),
        "unique_hassh": len(hasshes),
    }


def build_dashboard_payload(
    cowrie_path: Path,
    zeek_path: Path,
    limit: int = 50,
    enable_geoip: bool = True,
    geoip_cache_path: Path = DEFAULT_GEOIP_CACHE,
    window_seconds: float = 5.0,
    now_utc: datetime | None = None,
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

    rows = correlate_flows_stdlib(
        cowrie_events=cowrie_events,
        conn_records=conn_records,
        ssh_records=ssh_records,
        window_seconds=window_seconds,
        enable_geoip=enable_geoip,
        geoip_cache_path=geoip_cache_path,
    )

    current_utc = now_utc or datetime.now(timezone.utc)
    updated_utc = _format_utc_iso(current_utc)

    if not rows:
        source_info = _build_source_info(
            cowrie_path=cowrie_path,
            zeek_path=zeek_path,
            cowrie_active=cowrie_active,
            zeek_active=zeek_active,
            updated_utc=updated_utc,
            last_flow_utc=None,
        )
        return {
            "total_flows": 0,
            "unique_ips": 0,
            "unique_hassh": 0,
            "class_counts": {cls: 0 for cls in CANONICAL_CLASSES},
            "timeline": {"granularity": "hour", "buckets": []},
            "class_profiles": _build_class_profiles(rows),
            "conn_states": [],
            "top_asns": [],
            "top_hassh": [],
            "top_countries": [],
            "activity_24h": _build_activity_24h([], current_utc),
            "recent_flows": [],
            "source_info": source_info,
        }

    rows_with_dt: list[tuple[dict[str, Any], datetime]] = []
    for row in rows:
        dt = _parse_iso_datetime(row.get("timestamp"))
        if dt is not None:
            rows_with_dt.append((row, dt))

    last_flow_utc = _format_utc_iso(max(dt for _, dt in rows_with_dt)) if rows_with_dt else None

    total_flows = len(rows)
    class_counts = {cls: 0 for cls in CANONICAL_CLASSES}
    country_counts: dict[str, int] = {}
    unique_ips: set[str] = set()
    unique_hassh: set[str] = set()

    for row in rows:
        cls = _clean_str(row.get("label"), "")
        if cls in class_counts:
            class_counts[cls] += 1
        country = _clean_str(row.get("country"), "Unknown")
        country_counts[country] = country_counts.get(country, 0) + 1
        if row.get("src_ip_hash") is not None:
            unique_ips.add(str(row["src_ip_hash"]))
        if row.get("hassh") is not None:
            unique_hassh.add(str(row["hassh"]))

    sorted_countries = sorted(country_counts.items(), key=lambda item: (-item[1], item[0]))[:8]
    top_countries = [{"country": k, "count": int(v)} for k, v in sorted_countries]

    recent_rows = sorted(rows, key=lambda r: _clean_str(r.get("timestamp"), ""), reverse=True)[
        : max(0, int(limit))
    ]
    recent_flows: list[dict[str, Any]] = []
    for row in recent_rows:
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
                "orig_pkts": _safe_int(row.get("orig_pkts"), 0),
                "resp_pkts": _safe_int(row.get("resp_pkts"), 0),
                "orig_bytes": _safe_int(row.get("orig_bytes"), 0),
                "resp_bytes": _safe_int(row.get("resp_bytes"), 0),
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
        "unique_ips": len(unique_ips),
        "unique_hassh": len(unique_hassh),
        "class_counts": class_counts,
        "timeline": _build_timeline(rows_with_dt),
        "class_profiles": _build_class_profiles(rows),
        "conn_states": _build_conn_states(rows, total_flows),
        "top_asns": _build_top_asns(rows),
        "top_hassh": _build_top_hassh(rows),
        "top_countries": top_countries,
        "activity_24h": _build_activity_24h(rows_with_dt, current_utc),
        "recent_flows": recent_flows,
        "source_info": source_info,
    }


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def sign_aws_sigv4_headers(
    method: str,
    url: str,
    body: bytes,
    access_key_id: str,
    secret_access_key: str,
    *,
    content_type: str = "application/json; charset=utf-8",
    cache_control: str = "public, max-age=30",
    region: str = "auto",
    service: str = "s3",
    now_utc: datetime | None = None,
) -> dict[str, str]:
    """Compute AWS Signature Version 4 headers for an S3-compatible R2 request."""
    dt = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    amz_date = dt.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = dt.strftime("%Y%m%d")

    parsed = urllib.parse.urlsplit(url)
    canonical_uri = urllib.parse.quote(parsed.path or "/", safe="/-_.~")
    canonical_querystring = parsed.query
    payload_hash = hashlib.sha256(body).hexdigest()

    headers_to_sign = {
        "cache-control": cache_control,
        "content-type": content_type,
        "host": parsed.netloc,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
    }
    signed_header_names = sorted(headers_to_sign.keys())
    canonical_headers = "".join(f"{k}:{headers_to_sign[k].strip()}\n" for k in signed_header_names)
    signed_headers = ";".join(signed_header_names)

    canonical_request = "\n".join(
        [
            method.upper(),
            canonical_uri,
            canonical_querystring,
            canonical_headers,
            signed_headers,
            payload_hash,
        ]
    )

    credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            credential_scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )

    k_date = _hmac_sha256(f"AWS4{secret_access_key}".encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, service)
    k_signing = _hmac_sha256(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    authorization = (
        f"AWS4-HMAC-SHA256 Credential={access_key_id}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )

    return {
        "Host": parsed.netloc,
        "Content-Type": content_type,
        "Cache-Control": cache_control,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
        "Authorization": authorization,
    }


def upload_to_r2_sigv4(
    body: bytes,
    *,
    account_id: str,
    access_key_id: str,
    secret_access_key: str,
    bucket: str,
    object_key: str,
    cache_control: str = "public, max-age=30",
    endpoint_url: str | None = None,
    timeout: float = 15.0,
) -> int:
    """Upload a byte payload directly to Cloudflare R2 via S3-compatible SigV4 PUT."""
    base_url = (endpoint_url or f"https://{account_id}.r2.cloudflarestorage.com").rstrip("/")
    clean_key = object_key.lstrip("/")
    target_url = f"{base_url}/{bucket}/{clean_key}"

    headers = sign_aws_sigv4_headers(
        method="PUT",
        url=target_url,
        body=body,
        access_key_id=access_key_id,
        secret_access_key=secret_access_key,
        cache_control=cache_control,
    )
    req = urllib.request.Request(target_url, data=body, headers=headers, method="PUT")

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", None) or resp.getcode()
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"R2 upload failed with HTTP {exc.code}: {exc.reason}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"R2 upload connection error: {exc.reason}") from exc
    except OSError as exc:
        raise RuntimeError(f"R2 upload OS error: {exc}") from exc

    if int(status) not in (200, 201, 204):
        raise RuntimeError(f"R2 upload returned unexpected HTTP status {status}")
    return int(status)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Stdlib-only EC2 telemetry exporter for Cloudflare R2."
    )
    parser.add_argument(
        "--cowrie",
        type=Path,
        default=DEFAULT_COWRIE_PATH,
        help=f"Cowrie JSON file or directory (default: {DEFAULT_COWRIE_PATH})",
    )
    parser.add_argument(
        "--zeek",
        type=Path,
        default=DEFAULT_ZEEK_PATH,
        help=f"Zeek conn.log file or directory (default: {DEFAULT_ZEEK_PATH})",
    )
    parser.add_argument("--limit", type=int, default=50, help="Max flows in recent_flows (default: 50)")
    parser.add_argument("--window", type=float, default=5.0, help="Correlation window in seconds (default: 5.0)")
    parser.add_argument(
        "--no-geoip",
        action="store_true",
        help="Skip external GeoIP lookups (use cached entries or Unknown)",
    )
    parser.add_argument(
        "--geoip-cache",
        type=Path,
        default=DEFAULT_GEOIP_CACHE,
        help=f"GeoIP SHA-256 cache file path (default: {DEFAULT_GEOIP_CACHE})",
    )
    parser.add_argument(
        "--bucket",
        default=os.environ.get("R2_BUCKET", ""),
        help="Target R2 bucket name (env: R2_BUCKET)",
    )
    parser.add_argument(
        "--key",
        default=os.environ.get("R2_OBJECT_KEY", "live.json"),
        help="Target R2 object key (default: live.json, env: R2_OBJECT_KEY)",
    )
    parser.add_argument(
        "--cache-control",
        default=os.environ.get("R2_CACHE_CONTROL", "public, max-age=30"),
        help='Cache-Control header (default: "public, max-age=30", env: R2_CACHE_CONTROL)',
    )
    parser.add_argument(
        "--endpoint-url",
        default=os.environ.get("R2_ENDPOINT_URL", ""),
        help="Optional custom R2 S3 endpoint URL (env: R2_ENDPOINT_URL)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional local path to write the exported JSON snapshot",
    )
    parser.add_argument("--pretty", action="store_true", help="Pretty-print exported JSON")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Build and validate the JSON snapshot locally without uploading to R2",
    )
    parser.add_argument("--timeout", type=float, default=15.0, help="R2 HTTP upload timeout in seconds (default: 15.0)")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    payload = build_dashboard_payload(
        cowrie_path=args.cowrie,
        zeek_path=args.zeek,
        limit=args.limit,
        enable_geoip=not args.no_geoip,
        geoip_cache_path=args.geoip_cache,
        window_seconds=args.window,
    )
    serialized = json.dumps(
        payload,
        indent=2 if args.pretty else None,
        allow_nan=False,
    )

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(serialized + "\n", encoding="utf-8")
        print(f"Wrote snapshot ({payload['total_flows']} flows) -> {args.output}")

    if args.dry_run:
        print(
            f"Dry-run OK: {payload['total_flows']} flows, "
            f"mode={payload['source_info']['mode']}, "
            f"size={len(serialized.encode('utf-8'))} bytes"
        )
        return

    account_id = os.environ.get("R2_ACCOUNT_ID") or os.environ.get("CLOUDFLARE_ACCOUNT_ID", "")
    access_key_id = os.environ.get("R2_ACCESS_KEY_ID", "")
    secret_access_key = os.environ.get("R2_SECRET_ACCESS_KEY", "")

    missing = [
        name
        for name, val in (
            ("R2_BUCKET/--bucket", args.bucket),
            ("R2_ACCOUNT_ID", account_id),
            ("R2_ACCESS_KEY_ID", access_key_id),
            ("R2_SECRET_ACCESS_KEY", secret_access_key),
        )
        if not val
    ]
    if missing:
        print(f"ERROR: Missing required R2 configuration: {', '.join(missing)}", file=sys.stderr)
        sys.exit(1)

    status = upload_to_r2_sigv4(
        serialized.encode("utf-8"),
        account_id=account_id,
        access_key_id=access_key_id,
        secret_access_key=secret_access_key,
        bucket=args.bucket,
        object_key=args.key,
        cache_control=args.cache_control,
        endpoint_url=args.endpoint_url or None,
        timeout=args.timeout,
    )
    print(
        f"Uploaded {payload['total_flows']} flows "
        f"({len(serialized.encode('utf-8'))} bytes) -> r2://{args.bucket}/{args.key} (HTTP {status})"
    )


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
Ground-Truth Log Correlator for NDR & Encrypted Botnet Fingerprinting.

Joins Cowrie honeypot JSON logs (application-layer ground truth) with Zeek
conn.log and ssh.log JSON metadata using attacker source IP and a +/- 5s
timestamp proximity window. Outputs an anonymized CSV containing ONLY
encrypted network metadata features and behavioral ground-truth labels.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import ipaddress
import json
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd


OUTPUT_COLUMNS = [
    "uid",
    "src_ip_hash",
    "country",
    "city",
    "asn",
    "timestamp",
    "duration",
    "orig_bytes",
    "resp_bytes",
    "orig_pkts",
    "resp_pkts",
    "bytes_per_packet",
    "pkt_ratio",
    "orig_pkt_rate",
    "byte_asymmetry",
    "conn_state",
    "hassh",
    "label",
]


def parse_timestamp(value: Any) -> float | None:
    """Convert ISO-8601 string or epoch float/int to UTC Unix epoch seconds."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return float(text)
        except ValueError:
            pass
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    return None


def _safe_float(value: Any, default: float = 0.0) -> float:
    """Safely parse numeric value, handling None or Zeek '-' unset sentinel."""
    if value is None or value == "" or value == "-":
        return default
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _safe_int(value: Any, default: int = 0) -> int:
    """Safely parse integer value, handling None or Zeek '-' unset sentinel."""
    if value is None or value == "" or value == "-":
        return default
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def hash_ip(ip: str) -> str:
    """Return deterministic SHA-256 hex digest of an IP address for anonymization."""
    return hashlib.sha256(ip.encode("utf-8")).hexdigest()


DEFAULT_GEOIP_CACHE = Path("output/geoip_cache.json")


def _load_geoip_cache(cache_path: Path) -> dict[str, dict[str, str]]:
    if not cache_path.exists():
        return {}
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _save_geoip_cache(cache_path: Path, cache: dict[str, dict[str, str]]) -> None:
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_text(json.dumps(cache, indent=2), encoding="utf-8")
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
            info = {"country": "Unknown", "city": "-", "asn": "Unknown"}
            results[ip] = info
            continue
        to_query.append(ip)

    # Query ip-api.com in batches of up to 100 unique IPs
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
    """Load newline-delimited JSON (or a JSON array) from a plain or .gz log file."""
    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {path}")

    if path.suffix == ".gz":
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
            text = fh.read().strip()
    else:
        text = path.read_text(encoding="utf-8", errors="replace").strip()
    if not text:
        return []

    if text.startswith("["):
        data = json.loads(text)
        return [row for row in data if isinstance(row, dict)]

    records: list[dict[str, Any]] = []
    for line_num, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON at {path}:{line_num}: {exc}") from exc
        if isinstance(obj, dict):
            records.append(obj)
    return records


def resolve_zeek_paths(zeek_path: Path, ssh_path: Path | None) -> tuple[Path, Path | None]:
    """Resolve Zeek conn.log and optional ssh.log paths from file or directory."""
    if zeek_path.is_dir():
        conn_candidates = [zeek_path / "conn.log", zeek_path / "mock_conn.log"]
        conn_file = next((p for p in conn_candidates if p.exists()), None)
        if conn_file is None:
            raise FileNotFoundError(
                f"No conn.log or mock_conn.log found in directory: {zeek_path}"
            )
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


def correlate_flows(
    cowrie_events: list[dict[str, Any]],
    conn_records: list[dict[str, Any]],
    ssh_records: list[dict[str, Any]],
    window_seconds: float = 5.0,
    enable_geoip: bool = False,
) -> pd.DataFrame:
    """Match Zeek flows with Cowrie sessions and engineer metadata features."""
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

    # Index sessions by source IP for fast candidate matching
    sessions_by_ip: dict[str, list[dict[str, Any]]] = {}
    for s in sessions:
        sessions_by_ip.setdefault(s["src_ip"], []).append(s)

    # Build all valid candidate pairs within +/- window_seconds and sort by closest time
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
        geo_by_ip = lookup_geoip_batch([flow["src_ip"] for flow, _ in matched_pairs])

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

    df = pd.DataFrame(rows, columns=OUTPUT_COLUMNS)
    if not df.empty:
        df = df.sort_values("timestamp").reset_index(drop=True)
    return df


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Correlate Cowrie ground-truth logs with Zeek encrypted flow metadata."
    )
    parser.add_argument(
        "--cowrie",
        required=True,
        type=Path,
        help="Path to Cowrie JSON log file (e.g., sample_data/mock_cowrie.json).",
    )
    parser.add_argument(
        "--zeek",
        required=True,
        type=Path,
        help="Path to Zeek conn.log file or directory containing conn.log and ssh.log.",
    )
    parser.add_argument(
        "--ssh",
        required=False,
        type=Path,
        default=None,
        help="Optional explicit path to Zeek ssh.log (auto-detected if omitted).",
    )
    parser.add_argument(
        "--output",
        required=False,
        type=Path,
        default=Path("output/labeled_flows.csv"),
        help="Output CSV path (default: output/labeled_flows.csv).",
    )
    parser.add_argument(
        "--window",
        required=False,
        type=float,
        default=5.0,
        help="Timestamp proximity window in seconds (default: 5.0).",
    )
    parser.add_argument(
        "--no-geoip",
        action="store_true",
        help="Disable GeoIP country/ASN enrichment before hashing IPs.",
    )

    args = parser.parse_args()
    cowrie_events = load_cowrie_records(args.cowrie)
    conn_records, ssh_records = load_zeek_records(args.zeek, args.ssh)

    df = correlate_flows(
        cowrie_events=cowrie_events,
        conn_records=conn_records,
        ssh_records=ssh_records,
        window_seconds=args.window,
        enable_geoip=not args.no_geoip,
    )

    args.output.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(args.output, index=False)

    print(f"Correlated {len(df)} flows -> {args.output}")
    if not df.empty:
        print("Class distribution:")
        for label, count in df["label"].value_counts().items():
            print(f"  - {label}: {count}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
Lightweight Live NDR Attack Dashboard.

Reads live or sample Cowrie JSON and Zeek conn.log/ssh.log files, correlates
encrypted flow metadata with Cowrie ground-truth labels, and serves an
auto-refreshing web dashboard bound to localhost (safe for SSH tunneling).
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

# Allow running both as `python pipeline/live_dashboard.py` and imported in tests
_PIPELINE_DIR = Path(__file__).resolve().parent
if str(_PIPELINE_DIR) not in sys.path:
    sys.path.insert(0, str(_PIPELINE_DIR))

from correlate_logs import correlate_flows, load_cowrie_records, load_zeek_records  # noqa: E402

MITRE_TECHNIQUE_MAP = {
    "Scanner": "T1595 (Active Scanning)",
    "Automated_BruteForce": "T1110 (Brute Force)",
    "Interactive_Exploiter": "T1059 (Command & Scripting Interpreter)",
}

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>NDR Live Attack Telemetry &amp; HASSH Dashboard</title>
  <style>
    :root {
      --bg: #0b1020;
      --panel: #131a2e;
      --border: #232d4b;
      --text: #e6edf7;
      --muted: #8b98b8;
      --accent: #38bdf8;
      --scanner: #38bdf8;
      --brute: #f59e0b;
      --exploit: #ef4444;
      --ok: #10b981;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      padding: 20px;
    }
    header {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      margin-bottom: 20px;
      padding-bottom: 14px;
      border-bottom: 1px solid var(--border);
    }
    h1 { margin: 0; font-size: 1.35rem; letter-spacing: 0.2px; }
    .subtitle { color: var(--muted); font-size: 0.85rem; margin-top: 4px; }
    .controls { display: flex; align-items: center; gap: 10px; }
    .pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 5px 10px;
      border-radius: 999px;
      background: var(--panel);
      border: 1px solid var(--border);
      font-size: 0.8rem;
      color: var(--muted);
    }
    .dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: var(--ok);
    }
    .dot.paused { background: var(--brute); }
    button {
      background: var(--panel);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 6px 12px;
      cursor: pointer;
      font-size: 0.82rem;
    }
    button:hover { border-color: var(--accent); }
    .kpis {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
      gap: 14px;
      margin-bottom: 20px;
    }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 14px 16px;
    }
    .card-label { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; }
    .card-val { font-size: 1.7rem; font-weight: 700; margin-top: 6px; }
    .grid-2 {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
      gap: 16px;
      margin-bottom: 20px;
    }
    h2 { margin: 0 0 12px 0; font-size: 1rem; color: var(--text); }
    .bar-row { margin-bottom: 10px; }
    .bar-meta {
      display: flex;
      justify-content: space-between;
      font-size: 0.82rem;
      margin-bottom: 4px;
    }
    .bar-track {
      width: 100%;
      height: 8px;
      background: #0a0f1d;
      border-radius: 4px;
      overflow: hidden;
    }
    .bar-fill { height: 100%; border-radius: 4px; transition: width 0.3s ease; }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.83rem;
    }
    th, td {
      text-align: left;
      padding: 9px 10px;
      border-bottom: 1px solid var(--border);
      white-space: nowrap;
    }
    th { color: var(--muted); font-weight: 600; font-size: 0.76rem; text-transform: uppercase; }
    .table-wrap { overflow-x: auto; }
    .badge {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 600;
    }
    .badge-Scanner { background: rgba(56, 189, 248, 0.16); color: var(--scanner); }
    .badge-Automated_BruteForce { background: rgba(245, 158, 11, 0.16); color: var(--brute); }
    .badge-Interactive_Exploiter { background: rgba(239, 68, 68, 0.18); color: var(--exploit); }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.8rem; }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>NDR &amp; Encrypted Botnet Fingerprinting — Live Telemetry</h1>
      <div class="subtitle" id="source-info">Loading sensor sources...</div>
    </div>
    <div class="controls">
      <span class="pill"><span class="dot" id="live-dot"></span><span id="live-status">Live (__REFRESH__s)</span></span>
      <button id="toggle-btn" onclick="togglePolling()">Pause</button>
      <button onclick="fetchStats()">Refresh Now</button>
    </div>
  </header>

  <section class="kpis">
    <div class="card"><div class="card-label">Correlated Flows</div><div class="card-val" id="kpi-total">0</div></div>
    <div class="card"><div class="card-label">Scanners (T1595)</div><div class="card-val" style="color:var(--scanner)" id="kpi-scanner">0</div></div>
    <div class="card"><div class="card-label">Brute-Force (T1110)</div><div class="card-val" style="color:var(--brute)" id="kpi-brute">0</div></div>
    <div class="card"><div class="card-label">Exploiters (T1059)</div><div class="card-val" style="color:var(--exploit)" id="kpi-exploit">0</div></div>
    <div class="card"><div class="card-label">Unique IPs (SHA-256)</div><div class="card-val" id="kpi-ips">0</div></div>
    <div class="card"><div class="card-label">Unique HASSH</div><div class="card-val" id="kpi-hassh">0</div></div>
  </section>

  <section class="grid-2">
    <div class="card">
      <h2>Attack Class Distribution</h2>
      <div id="class-bars"></div>
    </div>
    <div class="card">
      <h2>Top Client HASSH Fingerprints</h2>
      <div id="hassh-bars"></div>
    </div>
    <div class="card">
      <h2>Top Attacker Countries (GeoIP)</h2>
      <div id="country-bars"></div>
    </div>
  </section>

  <section class="card">
    <h2>Recent Correlated Encrypted Flows (Zero Payload Inspection)</h2>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Timestamp (UTC)</th>
            <th>Attacker Hash</th>
            <th>Location</th>
            <th>ASN</th>
            <th>Classification</th>
            <th>MITRE ATT&amp;CK</th>
            <th>HASSH</th>
            <th>Duration (s)</th>
            <th>Pkts (Orig/Resp)</th>
            <th>Bytes (Orig/Resp)</th>
          </tr>
        </thead>
        <tbody id="flows-body"></tbody>
      </table>
    </div>
  </section>

  <script>
    const REFRESH_MS = __REFRESH__ * 1000;
    let polling = true;
    let timer = null;

    function escapeHtml(value) {
      return String(value ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;");
    }

    function renderBars(containerId, items, total, colorFn) {
      const el = document.getElementById(containerId);
      if (!items.length) {
        el.innerHTML = '<div class="subtitle">No data observed yet.</div>';
        return;
      }
      el.innerHTML = items.map(([name, count]) => {
        const pct = total > 0 ? Math.round((count / total) * 100) : 0;
        const color = colorFn(name);
        return `
          <div class="bar-row">
            <div class="bar-meta"><span><code>${escapeHtml(name)}</code></span><span>${count} (${pct}%)</span></div>
            <div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${color}"></div></div>
          </div>`;
      }).join("");
    }

    async function fetchStats() {
      try {
        const res = await fetch("/api/live", { cache: "no-store" });
        const data = await res.json();

        document.getElementById("source-info").textContent =
          `Cowrie: ${data.source_info.cowrie} | Zeek: ${data.source_info.zeek} | Updated: ${data.source_info.updated_utc}`;

        document.getElementById("kpi-total").textContent = data.total_flows;
        document.getElementById("kpi-scanner").textContent = data.class_counts.Scanner || 0;
        document.getElementById("kpi-brute").textContent = data.class_counts.Automated_BruteForce || 0;
        document.getElementById("kpi-exploit").textContent = data.class_counts.Interactive_Exploiter || 0;
        document.getElementById("kpi-ips").textContent = data.unique_ips;
        document.getElementById("kpi-hassh").textContent = data.unique_hassh;

        const classItems = Object.entries(data.class_counts);
        renderBars("class-bars", classItems, data.total_flows, (name) => {
          if (name === "Scanner") return "var(--scanner)";
          if (name === "Automated_BruteForce") return "var(--brute)";
          return "var(--exploit)";
        });

        const hasshItems = data.top_hassh.map((item) => [item.hassh, item.count]);
        renderBars("hassh-bars", hasshItems, data.total_flows, () => "var(--accent)");

        const countryItems = (data.top_countries || []).map((item) => [item.country, item.count]);
        renderBars("country-bars", countryItems, data.total_flows, () => "var(--ok)");

        const tbody = document.getElementById("flows-body");
        if (!data.recent_flows.length) {
          tbody.innerHTML = '<tr><td colspan="10" class="subtitle">Waiting for correlated SSH flows...</td></tr>';
        } else {
          tbody.innerHTML = data.recent_flows.map((f) => `
            <tr>
              <td>${escapeHtml(f.ts)}</td>
              <td><code>${escapeHtml(f.src_ip_hash_short)}</code></td>
              <td>${escapeHtml(f.location)}</td>
              <td><code>${escapeHtml(f.asn)}</code></td>
              <td><span class="badge badge-${escapeHtml(f.label)}">${escapeHtml(f.label)}</span></td>
              <td>${escapeHtml(f.mitre_technique)}</td>
              <td><code>${escapeHtml(f.hassh)}</code></td>
              <td>${Number(f.duration).toFixed(2)}</td>
              <td>${f.orig_pkts} / ${f.resp_pkts}</td>
              <td>${f.orig_bytes} / ${f.resp_bytes}</td>
            </tr>
          `).join("");
        }
      } catch (err) {
        document.getElementById("source-info").textContent = `Error fetching telemetry: ${err}`;
      } finally {
        if (polling) {
          timer = setTimeout(fetchStats, REFRESH_MS);
        }
      }
    }

    function togglePolling() {
      polling = !polling;
      document.getElementById("toggle-btn").textContent = polling ? "Pause" : "Resume";
      document.getElementById("live-dot").classList.toggle("paused", !polling);
      document.getElementById("live-status").textContent = polling ? "Live (__REFRESH__s)" : "Paused";
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      if (polling) {
        fetchStats();
      }
    }

    fetchStats();
  </script>
</body>
</html>
"""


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

    df = correlate_flows(
        cowrie_events=cowrie_events,
        conn_records=conn_records,
        ssh_records=ssh_records,
        enable_geoip=enable_geoip,
    )

    updated_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if df.empty:
        return {
            "total_flows": 0,
            "unique_ips": 0,
            "unique_hassh": 0,
            "class_counts": {
                "Scanner": 0,
                "Automated_BruteForce": 0,
                "Interactive_Exploiter": 0,
            },
            "top_hassh": [],
            "top_countries": [],
            "recent_flows": [],
            "source_info": {
                "cowrie": str(cowrie_path),
                "zeek": str(zeek_path),
                "updated_utc": updated_utc,
            },
        }

    counts = df["label"].value_counts().to_dict()
    class_counts = {
        "Scanner": int(counts.get("Scanner", 0)),
        "Automated_BruteForce": int(counts.get("Automated_BruteForce", 0)),
        "Interactive_Exploiter": int(counts.get("Interactive_Exploiter", 0)),
    }

    top_hassh_series = df["hassh"].fillna("unknown").value_counts().head(8)
    top_hassh = [{"hassh": str(k), "count": int(v)} for k, v in top_hassh_series.items()]

    top_countries_series = df["country"].fillna("Unknown").value_counts().head(8)
    top_countries = [{"country": str(k), "count": int(v)} for k, v in top_countries_series.items()]

    recent_df = df.sort_values(by="timestamp", ascending=False).head(limit)
    recent_flows = []
    for _, row in recent_df.iterrows():
        ts_str = str(row["timestamp"])
        label = str(row["label"])
        country = str(row.get("country", "Unknown"))
        city = str(row.get("city", "-"))
        location = f"{country} ({city})" if city and city != "-" else country
        recent_flows.append(
            {
                "ts": ts_str,
                "src_ip_hash_short": str(row["src_ip_hash"])[:12] + "...",
                "location": location,
                "asn": str(row.get("asn", "Unknown")),
                "label": label,
                "mitre_technique": MITRE_TECHNIQUE_MAP.get(label, "Unknown"),
                "hassh": str(row["hassh"]),
                "duration": float(row["duration"]),
                "orig_pkts": int(row["orig_pkts"]),
                "resp_pkts": int(row["resp_pkts"]),
                "orig_bytes": int(row["orig_bytes"]),
                "resp_bytes": int(row["resp_bytes"]),
            }
        )

    return {
        "total_flows": int(len(df)),
        "unique_ips": int(df["src_ip_hash"].nunique()),
        "unique_hassh": int(df["hassh"].nunique()),
        "class_counts": class_counts,
        "top_hassh": top_hassh,
        "top_countries": top_countries,
        "recent_flows": recent_flows,
        "source_info": {
            "cowrie": str(cowrie_path),
            "zeek": str(zeek_path),
            "updated_utc": updated_utc,
        },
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


def create_handler(cowrie_path: Path, zeek_path: Path, refresh_seconds: int) -> type[BaseHTTPRequestHandler]:
    """Create an HTTP request handler bound to the given log paths."""
    html_bytes = DASHBOARD_HTML.replace("__REFRESH__", str(refresh_seconds)).encode("utf-8")
    cache_lock = threading.Lock()
    cache_state: dict[str, Any] = {"sig": None, "body": b""}

    class DashboardHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path.startswith("/api/live"):
                sig = (_path_signature(cowrie_path), _path_signature(zeek_path))
                with cache_lock:
                    if cache_state["sig"] != sig:
                        payload = build_dashboard_payload(cowrie_path, zeek_path)
                        cache_state["body"] = json.dumps(payload).encode("utf-8")
                        cache_state["sig"] = sig
                    body = cache_state["body"]
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path in ("/", "/index.html"):
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html_bytes)))
                self.end_headers()
                self.wfile.write(html_bytes)
                return

            self.send_error(404, "Not Found")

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
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    handler = create_handler(args.cowrie, args.zeek, max(1, args.refresh))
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

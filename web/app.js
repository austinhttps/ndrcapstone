(() => {
  "use strict";

  const DEFAULT_CONFIG = {
    telemetryUrl: "/api/live",
    refreshSeconds: 3,
    mode: "local",
  };

  const CANONICAL_CLASSES = [
    "Scanner",
    "Automated_BruteForce",
    "Interactive_Exploiter",
  ];

  const CLASS_SHORT_LABELS = {
    Scanner: "Scanner",
    Automated_BruteForce: "BruteForce",
    Interactive_Exploiter: "Exploiter",
  };

  const CLASS_COLORS = {
    Scanner: "var(--scanner)",
    Automated_BruteForce: "var(--brute)",
    Interactive_Exploiter: "var(--exploit)",
  };

  const CLASS_HEX = {
    Scanner: "#38bdf8",
    Automated_BruteForce: "#f59e0b",
    Interactive_Exploiter: "#ef4444",
  };

  const ZEEK_DESCRIPTIONS = {
    SF: "Normal establishment & termination",
    S0: "Connection attempt seen, no reply",
    REJ: "Connection attempt rejected",
    RSTO: "Originator aborted (RST)",
    RSTR: "Responder sent RST",
    RSTOS0: "Originator sent SYN then RST",
    RSTRH: "Responder sent SYN-ACK then RST",
    SH: "Originator sent SYN then FIN",
    SHR: "Responder sent SYN-ACK then FIN",
    S1: "Established, not terminated",
    S2: "Established, originator closed",
    S3: "Established, responder closed",
    OTH: "No SYN seen (mid-stream)",
  };

  let activeConfig = { ...DEFAULT_CONFIG };
  let polling = true;
  let timer = null;
  let lastTimelineBuckets = [];
  let inFlight = false;

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function toCleanIso(isoStr) {
    if (!isoStr) return "";
    const ms = Date.parse(String(isoStr));
    if (!Number.isFinite(ms)) return String(isoStr);
    return new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
  }

  function formatRelativeTime(isoStr, nowMs = Date.now()) {
    if (!isoStr) return "unknown";
    const tsMs = Date.parse(String(isoStr));
    if (!Number.isFinite(tsMs)) return String(isoStr);
    const diffSec = Math.max(0, Math.floor((nowMs - tsMs) / 1000));
    if (diffSec < 60) return "just now";
    const mins = Math.floor(diffSec / 60);
    if (mins < 60) return `${mins}m ago`;
    const hours = Math.floor(mins / 60);
    if (hours < 24) return `${hours}h ago`;
    const days = Math.floor(hours / 24);
    return `${days}d ago`;
  }

  function formatPct(count, total) {
    const n = Number(count) || 0;
    const d = Number(total) || 0;
    if (d <= 0 || n <= 0) return "0%";
    const pct = (n / d) * 100;
    if (pct < 0.05) return "<0.1%";
    if (pct < 10) return `${pct.toFixed(1)}%`;
    return `${Math.round(pct)}%`;
  }

  function formatBytes(bytes) {
    const val = Math.max(0, Number(bytes) || 0);
    if (val < 1024) return `${Math.round(val)} B`;
    if (val < 1048576) return `${(val / 1024).toFixed(1)} KB`;
    return `${(val / 1048576).toFixed(2)} MB`;
  }

  function formatDuration(sec) {
    const val = Math.max(0, Number(sec) || 0);
    if (val < 1) return `${Math.round(val * 1000)} ms`;
    if (val < 60) return `${val.toFixed(2)} s`;
    const mins = Math.floor(val / 60);
    const remSec = Math.round(val % 60);
    return `${mins}m ${remSec}s`;
  }

  function truncateHassh(hassh) {
    const s = String(hassh ?? "unknown");
    if (s.length <= 20) return s;
    return `${s.slice(0, 12)}...${s.slice(-4)}`;
  }

  function validateUrl(raw) {
    if (!raw || typeof raw !== "string") return null;
    try {
      const url = new URL(raw.trim(), window.location.href);
      if (url.protocol === "http:" || url.protocol === "https:") {
        return url.toString();
      }
    } catch {
      return null;
    }
    return null;
  }

  async function resolveConfig() {
    let resolved = { ...DEFAULT_CONFIG };

    try {
      const res = await fetch("./config.json", { cache: "no-store" });
      if (res.ok) {
        const cfg = await res.json();
        const cfgUrl = validateUrl(cfg?.telemetryUrl);
        if (cfgUrl) resolved.telemetryUrl = cfgUrl;
        const cfgRefresh = Number(cfg?.refreshSeconds);
        if (Number.isFinite(cfgRefresh) && cfgRefresh >= 1) {
          resolved.refreshSeconds = Math.floor(cfgRefresh);
        }
        if (cfg?.mode === "static" || cfg?.mode === "local") {
          resolved.mode = cfg.mode;
        }
      }
    } catch {
      // Fallback to DEFAULT_CONFIG (/api/live, 3s, local)
    }

    const params = new URLSearchParams(window.location.search);
    const rawOverride =
      params.get("source") || params.get("telemetry") || params.get("data");
    if (rawOverride) {
      const validOverride = validateUrl(rawOverride);
      if (validOverride) {
        resolved.telemetryUrl = validOverride;
        resolved.mode = validOverride.includes("/api/live") ? "local" : "static";
      }
    }

    const refreshOverride = Number(params.get("refresh"));
    if (Number.isFinite(refreshOverride) && refreshOverride >= 1) {
      resolved.refreshSeconds = Math.floor(refreshOverride);
    }

    return resolved;
  }

  function updateStatusControls(statusState) {
    const dot = document.getElementById("live-dot");
    const statusText = document.getElementById("live-status");
    const toggleBtn = document.getElementById("toggle-btn");
    const modeBadge = document.getElementById("mode-badge");

    const isStatic = activeConfig.mode === "static";
    modeBadge.textContent = isStatic ? "Static Snapshot" : "Local Live";
    modeBadge.classList.toggle("mode-static", isStatic);
    modeBadge.classList.toggle("mode-local", !isStatic);

    toggleBtn.textContent = polling ? "Pause" : "Resume";
    toggleBtn.setAttribute("aria-pressed", String(!polling));

    dot.classList.remove("active", "paused", "error");
    if (!polling) {
      dot.classList.add("paused");
      statusText.textContent = "Paused";
      return;
    }

    if (statusState === "error") {
      dot.classList.add("error");
      statusText.textContent = "Error";
      return;
    }

    dot.classList.add("active");
    const modeLabel = isStatic ? "Static" : "Live";
    statusText.textContent = `${modeLabel} (${activeConfig.refreshSeconds}s)`;
  }

  function renderKpis(data) {
    const counts = data.class_counts || {};
    const act = data.activity_24h || {};
    const actClasses = act.class_counts || {};

    document.getElementById("kpi-total").textContent = String(data.total_flows ?? 0);
    document.getElementById("kpi-scanner").textContent = String(counts.Scanner ?? 0);
    document.getElementById("kpi-brute").textContent = String(counts.Automated_BruteForce ?? 0);
    document.getElementById("kpi-exploit").textContent = String(counts.Interactive_Exploiter ?? 0);
    document.getElementById("kpi-ips").textContent = String(data.unique_ips ?? 0);
    document.getElementById("kpi-hassh").textContent = String(data.unique_hassh ?? 0);

    const total24 = Number(act.total) || 0;
    const delta24 = Number(act.delta_vs_prev_24h) || 0;
    const totalDeltaEl = document.getElementById("kpi-total-delta");
    let totalBadgeText = total24 > 0 ? `+${total24} (24h)` : "0 (24h)";
    if (delta24 > 0) {
      totalBadgeText += ` · ↑ +${delta24} vs prior 24h`;
    } else if (delta24 < 0) {
      totalBadgeText += ` · ↓ ${delta24} vs prior 24h`;
    }
    totalDeltaEl.textContent = totalBadgeText;
    totalDeltaEl.className = "delta-badge";
    if (delta24 > 0) totalDeltaEl.classList.add("delta-up");
    else if (delta24 < 0) totalDeltaEl.classList.add("delta-down");
    else if (total24 > 0) totalDeltaEl.classList.add("delta-active");
    else totalDeltaEl.classList.add("delta-neutral");

    const simpleBadges = [
      ["kpi-scanner-delta", actClasses.Scanner],
      ["kpi-brute-delta", actClasses.Automated_BruteForce],
      ["kpi-exploit-delta", actClasses.Interactive_Exploiter],
      ["kpi-ips-delta", act.unique_ips],
      ["kpi-hassh-delta", act.unique_hassh],
    ];
    for (const [id, rawVal] of simpleBadges) {
      const el = document.getElementById(id);
      const v = Number(rawVal) || 0;
      el.textContent = v > 0 ? `+${v} (24h)` : "0 (24h)";
      el.className = `delta-badge ${v > 0 ? "delta-active" : "delta-neutral"}`;
    }
  }

  function renderBars(containerId, items, total, colorFn) {
    const el = document.getElementById(containerId);
    if (!items || !items.length) {
      el.innerHTML = '<div class="empty-state">No data observed yet.</div>';
      return;
    }

    el.innerHTML = items
      .map((item) => {
        const count = Number(item.count) || 0;
        const rawPct = total > 0 ? (count / total) * 100 : 0;
        const pctLabel = formatPct(count, total);
        const color = colorFn(item);
        const nonzeroClass = count > 0 ? " nonzero" : "";
        const widthPct = count > 0 ? Math.min(100, rawPct).toFixed(2) : "0";
        const subHtml = item.sub
          ? `<div class="bar-sub" title="${escapeHtml(item.title || item.sub)}">${escapeHtml(item.sub)}</div>`
          : "";
        const labelHtml = item.isCode
          ? `<code class="bar-label-text" title="${escapeHtml(item.title || item.label)}">${escapeHtml(item.label)}</code>`
          : `<span class="bar-label-text" title="${escapeHtml(item.title || item.label)}">${escapeHtml(item.label)}</span>`;

        return `
          <div class="bar-row">
            <div class="bar-meta">
              <div class="bar-label-wrap">${labelHtml}</div>
              <span class="bar-stat">${count} (${pctLabel})</span>
            </div>
            ${subHtml}
            <div class="bar-track">
              <div class="bar-fill${nonzeroClass}" style="width:${widthPct}%;background:${color}"></div>
            </div>
          </div>`;
      })
      .join("");
  }

  function renderTimeline(timeline) {
    const container = document.getElementById("timeline-chart");
    const subtitle = document.getElementById("timeline-subtitle");
    const buckets = Array.isArray(timeline?.buckets) ? timeline.buckets : [];
    const granularity = timeline?.granularity === "day" ? "day" : "hour";
    lastTimelineBuckets = buckets;

    subtitle.textContent =
      granularity === "day"
        ? "Daily stacked correlated SSH flows by class (UTC)"
        : "Hourly stacked correlated SSH flows by class (UTC)";

    if (!buckets.length) {
      container.innerHTML = '<div class="empty-state">No timeline buckets observed yet.</div>';
      hideTimelineTooltip();
      return;
    }

    const width = 760;
    const height = 230;
    const padLeft = 42;
    const padRight = 16;
    const padTop = 14;
    const padBottom = 34;
    const plotW = width - padLeft - padRight;
    const plotH = height - padTop - padBottom;

    const bucketTotals = buckets.map((b) => {
      const s = Number(b.Scanner) || 0;
      const br = Number(b.Automated_BruteForce) || 0;
      const ex = Number(b.Interactive_Exploiter) || 0;
      return Math.max(Number(b.total) || 0, s + br + ex);
    });
    const maxTotal = Math.max(1, ...bucketTotals);

    const tickValues = [0, Math.round(maxTotal / 2), maxTotal];
    const uniqueTicks = [...new Set(tickValues)];

    const gridSvg = uniqueTicks
      .map((tick) => {
        const y = padTop + plotH - (tick / maxTotal) * plotH;
        return `
          <line class="chart-grid-line" x1="${padLeft}" y1="${y.toFixed(1)}" x2="${width - padRight}" y2="${y.toFixed(1)}" />
          <text class="chart-axis-text" x="${padLeft - 8}" y="${(y + 4).toFixed(1)}" text-anchor="end">${tick}</text>
        `;
      })
      .join("");

    const count = buckets.length;
    const slotW = plotW / count;
    const barW = count === 1 ? Math.min(54, slotW * 0.45) : Math.max(4, Math.min(44, slotW * 0.72));
    const labelStep = count <= 12 ? 1 : Math.ceil(count / 8);

    const barsSvg = buckets
      .map((b, idx) => {
        const slotX = padLeft + idx * slotW;
        const barX = slotX + (slotW - barW) / 2;

        const segments = CANONICAL_CLASSES.map((cls) => ({
          cls,
          val: Math.max(0, Number(b[cls]) || 0),
          fill: CLASS_HEX[cls],
        })).filter((s) => s.val > 0);

        let rectsSvg = "";
        if (segments.length > 0) {
          const minSegPx = 3;
          const rawHeights = segments.map((s) => (s.val / maxTotal) * plotH);
          let heights = rawHeights.map((h) => Math.max(minSegPx, h));
          const sumH = heights.reduce((acc, h) => acc + h, 0);

          if (sumH > plotH) {
            const fixedCount = heights.filter((h) => h <= minSegPx).length;
            const minReserve = fixedCount * minSegPx;
            const flexBudget = Math.max(0, plotH - minReserve);
            const flexSum = heights
              .filter((h) => h > minSegPx)
              .reduce((acc, h) => acc + h, 0);

            heights = heights.map((h) => {
              if (h <= minSegPx) return Math.min(minSegPx, plotH / heights.length);
              return flexSum > 0 ? (h / flexSum) * flexBudget : h;
            });
          }

          let cursorY = padTop + plotH;
          rectsSvg = segments
            .map((seg, sIdx) => {
              const segH = Math.max(0, heights[sIdx]);
              cursorY -= segH;
              return `<rect x="${barX.toFixed(1)}" y="${cursorY.toFixed(1)}" width="${barW.toFixed(1)}" height="${segH.toFixed(1)}" fill="${seg.fill}" rx="1.5" />`;
            })
            .join("");
        }

        const showLabel = idx % labelStep === 0 || (count <= 12);
        const labelX = slotX + slotW / 2;
        const labelSvg = showLabel
          ? `<text class="chart-axis-text" x="${labelX.toFixed(1)}" y="${height - 10}" text-anchor="middle">${escapeHtml(b.label || "")}</text>`
          : "";

        const total = bucketTotals[idx];
        const aria = `${b.label || b.bucket_utc}: ${total} flows`;

        return `
          <g class="timeline-bar-group" data-idx="${idx}" tabindex="0" role="img" aria-label="${escapeHtml(aria)}">
            <rect class="timeline-hit" x="${slotX.toFixed(1)}" y="${padTop}" width="${slotW.toFixed(1)}" height="${plotH}" fill="transparent" />
            ${rectsSvg}
            ${labelSvg}
          </g>
        `;
      })
      .join("");

    container.innerHTML = `
      <svg class="chart-svg" viewBox="0 0 ${width} ${height}" role="img" aria-label="Attack activity over time stacked bar chart">
        ${gridSvg}
        <line class="chart-axis-line" x1="${padLeft}" y1="${padTop + plotH}" x2="${width - padRight}" y2="${padTop + plotH}" />
        ${barsSvg}
      </svg>
    `;
  }

  function showTimelineTooltip(idx, clientX, clientY) {
    const tooltip = document.getElementById("timeline-tooltip");
    const bucket = lastTimelineBuckets[idx];
    if (!tooltip || !bucket) return;

    const s = Number(bucket.Scanner) || 0;
    const br = Number(bucket.Automated_BruteForce) || 0;
    const ex = Number(bucket.Interactive_Exploiter) || 0;
    const total = Number(bucket.total) || s + br + ex;

    tooltip.innerHTML = `
      <div class="tooltip-title">${escapeHtml(bucket.label || "")}</div>
      <div class="tooltip-sub">${escapeHtml(toCleanIso(bucket.bucket_utc || ""))}</div>
      <div class="tooltip-row"><span>Total Flows</span><strong>${total}</strong></div>
      <div class="tooltip-row"><span style="color:var(--scanner)">Scanner</span><span>${s}</span></div>
      <div class="tooltip-row"><span style="color:var(--brute)">Brute-Force</span><span>${br}</span></div>
      <div class="tooltip-row"><span style="color:var(--exploit)">Exploiter</span><span>${ex}</span></div>
    `;
    tooltip.hidden = false;

    const offset = 14;
    const maxLeft = Math.max(8, window.innerWidth - 220);
    const maxTop = Math.max(8, window.innerHeight - 150);
    const left = Math.min(maxLeft, Math.max(8, clientX + offset));
    const top = Math.min(maxTop, Math.max(8, clientY - 24));
    tooltip.style.left = `${left}px`;
    tooltip.style.top = `${top}px`;
  }

  function hideTimelineTooltip() {
    const tooltip = document.getElementById("timeline-tooltip");
    if (tooltip) tooltip.hidden = true;
  }

  function renderClassProfiles(profiles) {
    const el = document.getElementById("class-profiles");
    const list = Array.isArray(profiles) ? profiles : [];
    const byClass = new Map(list.map((p) => [p.label, p]));
    const ordered = CANONICAL_CLASSES.map(
      (cls) =>
        byClass.get(cls) || {
          label: cls,
          mitre_technique: cls,
          count: 0,
          median_duration_s: 0,
          median_orig_pkt_rate: 0,
          median_byte_asymmetry: 0,
          median_bytes_per_packet: 0,
        }
    );

    const maxDuration = Math.max(0, ...ordered.map((p) => Number(p.median_duration_s) || 0));
    const maxPktRate = Math.max(0, ...ordered.map((p) => Number(p.median_orig_pkt_rate) || 0));
    const maxAsym = Math.max(0, ...ordered.map((p) => Number(p.median_byte_asymmetry) || 0));
    const maxBpp = Math.max(0, ...ordered.map((p) => Number(p.median_bytes_per_packet) || 0));

    function metricRow(label, rawVal, formatted, maxVal, color) {
      const val = Math.max(0, Number(rawVal) || 0);
      const nonzero = val > 0 && maxVal > 0;
      const widthPct = nonzero ? Math.min(100, (val / maxVal) * 100).toFixed(1) : "0";
      return `
        <div class="profile-metric">
          <div class="profile-metric-row">
            <span class="profile-metric-label">${escapeHtml(label)}</span>
            <span class="profile-val">${escapeHtml(formatted)}</span>
          </div>
          <div class="mini-bar-track">
            <div class="mini-bar-fill${nonzero ? " nonzero" : ""}" style="width:${widthPct}%;background:${color}"></div>
          </div>
        </div>
      `;
    }

    el.innerHTML = ordered
      .map((p) => {
        const cls = p.label;
        const color = CLASS_COLORS[cls] || "var(--accent)";
        const dur = Number(p.median_duration_s) || 0;
        const rate = Number(p.median_orig_pkt_rate) || 0;
        const asym = Number(p.median_byte_asymmetry) || 0;
        const bpp = Number(p.median_bytes_per_packet) || 0;

        return `
          <div class="profile-card">
            <div class="profile-card-top">
              <span class="badge badge-${escapeHtml(cls)}">${escapeHtml(CLASS_SHORT_LABELS[cls] || cls)}</span>
              <span class="profile-count">${Number(p.count) || 0} flows</span>
            </div>
            <div class="profile-mitre">${escapeHtml(p.mitre_technique || "")}</div>
            ${metricRow("Median Duration", dur, formatDuration(dur), maxDuration, color)}
            ${metricRow("Orig Pkt Rate", rate, `${rate.toFixed(2)} pkt/s`, maxPktRate, color)}
            ${metricRow("Byte Asymmetry", asym, `${asym.toFixed(2)}x`, maxAsym, color)}
            ${metricRow("Bytes / Packet", bpp, `${bpp.toFixed(1)} B/pkt`, maxBpp, color)}
          </div>
        `;
      })
      .join("");
  }

  function renderConnStates(connStates, totalFlows) {
    const items = (Array.isArray(connStates) ? connStates : []).map((st) => {
      const code = String(st.state || "unknown");
      const desc = st.description || ZEEK_DESCRIPTIONS[code] || "Other / Unclassified state";
      return {
        label: code,
        count: Number(st.count) || 0,
        sub: desc,
        title: `${code}: ${desc}`,
        isCode: true,
      };
    });

    renderBars("conn-state-bars", items, totalFlows, (item) => {
      if (item.label === "SF") return "var(--ok)";
      if (item.label === "S0" || item.label === "REJ") return "var(--brute)";
      if (item.label.startsWith("RST")) return "var(--exploit)";
      return "var(--accent)";
    });
  }

  function renderHasshBreakdown(topHassh) {
    const el = document.getElementById("hassh-bars");
    const list = Array.isArray(topHassh) ? topHassh : [];
    if (!list.length) {
      el.innerHTML = '<div class="empty-state">No HASSH fingerprints observed yet.</div>';
      return;
    }

    el.innerHTML = list
      .map((item) => {
        const hassh = String(item.hassh || "unknown");
        const count = Number(item.count) || 0;
        const dom = item.dominant_class || "Scanner";
        const clsCounts = item.class_counts || {};
        const segTotal =
          (Number(clsCounts.Scanner) || 0) +
          (Number(clsCounts.Automated_BruteForce) || 0) +
          (Number(clsCounts.Interactive_Exploiter) || 0) || count;

        let segmentsHtml = "";
        if (segTotal > 0) {
          segmentsHtml = CANONICAL_CLASSES.map((cls) => {
            const c = Number(clsCounts[cls]) || 0;
            if (c <= 0) return "";
            const pct = Math.min(100, (c / segTotal) * 100).toFixed(2);
            const title = `${CLASS_SHORT_LABELS[cls] || cls}: ${c} (${formatPct(c, segTotal)})`;
            return `<div class="stack-seg stack-${escapeHtml(cls)} nonzero" style="width:${pct}%" title="${escapeHtml(title)}"></div>`;
          }).join("");
        }

        if (!segmentsHtml && count > 0) {
          segmentsHtml = `<div class="stack-seg stack-${escapeHtml(dom)} nonzero" style="width:100%"></div>`;
        }

        return `
          <div class="bar-row">
            <div class="bar-meta">
              <div class="bar-label-wrap">
                <button type="button" class="copy-hassh" data-hassh="${escapeHtml(hassh)}" title="${escapeHtml(hassh)} — Click to copy">
                  <span>${escapeHtml(truncateHassh(hassh))}</span>
                  <span class="copy-tag">Copy</span>
                </button>
                <span class="badge badge-${escapeHtml(dom)}">${escapeHtml(CLASS_SHORT_LABELS[dom] || dom)}</span>
              </div>
              <span class="bar-stat">${count}</span>
            </div>
            <div class="stack-track" aria-label="Class breakdown for ${escapeHtml(hassh)}">${segmentsHtml}</div>
          </div>
        `;
      })
      .join("");
  }

  function renderFlowsTable(flows) {
    const tbody = document.getElementById("flows-body");
    if (!Array.isArray(flows) || !flows.length) {
      tbody.innerHTML =
        '<tr><td colspan="11" class="empty-state">Waiting for correlated SSH flows...</td></tr>';
      return;
    }

    const nowMs = Date.now();
    tbody.innerHTML = flows
      .map((f) => {
        const cleanIso = toCleanIso(f.ts);
        const relTime = formatRelativeTime(f.ts, nowMs);
        const hassh = String(f.hassh || "unknown");
        const origBytes = Number(f.orig_bytes) || 0;
        const respBytes = Number(f.resp_bytes) || 0;
        const origPkts = Number(f.orig_pkts) || 0;
        const respPkts = Number(f.resp_pkts) || 0;
        const duration = Number(f.duration) || 0;
        const connState = String(f.conn_state || "unknown");
        const stateDesc = ZEEK_DESCRIPTIONS[connState] || "Zeek connection state";

        return `
          <tr>
            <td title="${escapeHtml(cleanIso)}">${escapeHtml(relTime)}</td>
            <td><code>${escapeHtml(f.src_ip_hash_short)}</code></td>
            <td>${escapeHtml(f.location)}</td>
            <td><code>${escapeHtml(f.asn)}</code></td>
            <td><span class="badge badge-${escapeHtml(f.label)}">${escapeHtml(f.label)}</span></td>
            <td>${escapeHtml(f.mitre_technique)}</td>
            <td><span class="state-pill" title="${escapeHtml(stateDesc)}">${escapeHtml(connState)}</span></td>
            <td>
              <button type="button" class="copy-hassh" data-hassh="${escapeHtml(hassh)}" title="${escapeHtml(hassh)} — Click to copy">
                <span>${escapeHtml(truncateHassh(hassh))}</span>
              </button>
            </td>
            <td class="num">${escapeHtml(formatDuration(duration))}</td>
            <td class="num">${origPkts} / ${respPkts}</td>
            <td class="num" title="${origBytes} B orig / ${respBytes} B resp">${escapeHtml(formatBytes(origBytes))} / ${escapeHtml(formatBytes(respBytes))}</td>
          </tr>
        `;
      })
      .join("");
  }

  function renderPayload(data) {
    const srcInfo = data.source_info || {};
    const sensorStatus =
      srcInfo.sensor_status || "Cowrie + Zeek Telemetry (Encrypted Metadata Only)";
    const updatedIso = toCleanIso(srcInfo.updated_utc || "");
    const sourceEl = document.getElementById("source-info");
    sourceEl.classList.remove("error-banner");
    sourceEl.textContent = updatedIso
      ? `${sensorStatus} · Updated: ${updatedIso}`
      : sensorStatus;

    const lastFlowPill = document.getElementById("last-flow-pill");
    const lastFlowIso = toCleanIso(srcInfo.last_flow_utc);
    if (lastFlowIso) {
      lastFlowPill.textContent = `Last flow received ${formatRelativeTime(lastFlowIso)}`;
      lastFlowPill.title = lastFlowIso;
    } else {
      lastFlowPill.textContent = "No flows yet";
      lastFlowPill.title = "No correlated flows recorded yet";
    }

    renderKpis(data);
    renderTimeline(data.timeline);

    const totalFlows = Number(data.total_flows) || 0;
    const classItems = CANONICAL_CLASSES.map((cls) => ({
      label: cls,
      count: Number((data.class_counts || {})[cls]) || 0,
      isCode: true,
    }));
    renderBars("class-bars", classItems, totalFlows, (item) => CLASS_COLORS[item.label] || "var(--accent)");

    renderClassProfiles(data.class_profiles);
    renderConnStates(data.conn_states, totalFlows);
    renderHasshBreakdown(data.top_hassh);

    const asnItems = (data.top_asns || []).map((a) => ({
      label: a.asn || "Unknown",
      count: Number(a.count) || 0,
      isCode: true,
    }));
    renderBars("asn-bars", asnItems, totalFlows, () => "var(--accent)");

    const countryItems = (data.top_countries || []).map((c) => ({
      label: c.country || "Unknown",
      count: Number(c.count) || 0,
      isCode: false,
    }));
    renderBars("country-bars", countryItems, totalFlows, () => "var(--ok)");

    renderFlowsTable(data.recent_flows);
  }

  async function fetchStats() {
    if (inFlight) return;
    inFlight = true;
    try {
      const res = await fetch(activeConfig.telemetryUrl, { cache: "no-store" });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status} ${res.statusText}`);
      }
      const data = await res.json();
      renderPayload(data);
      updateStatusControls("ok");
    } catch (err) {
      const sourceEl = document.getElementById("source-info");
      sourceEl.classList.add("error-banner");
      sourceEl.textContent = `Error fetching telemetry (${activeConfig.telemetryUrl}): ${err?.message || err}`;
      updateStatusControls("error");
    } finally {
      inFlight = false;
      scheduleNextPoll();
    }
  }

  function scheduleNextPoll() {
    if (timer) {
      clearTimeout(timer);
      timer = null;
    }
    if (polling) {
      timer = setTimeout(fetchStats, activeConfig.refreshSeconds * 1000);
    }
  }

  function togglePolling() {
    polling = !polling;
    updateStatusControls("ok");
    if (timer) {
      clearTimeout(timer);
      timer = null;
    }
    if (polling) {
      fetchStats();
    }
  }

  async function copyHassh(button) {
    const value = button.dataset.hassh;
    if (!value) return;

    let copied = false;
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      try {
        await navigator.clipboard.writeText(value);
        copied = true;
      } catch {
        copied = false;
      }
    }

    if (!copied) {
      const ta = document.createElement("textarea");
      ta.value = value;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try {
        copied = document.execCommand("copy");
      } catch {
        copied = false;
      }
      document.body.removeChild(ta);
    }

    if (copied) {
      button.classList.add("copied");
      const tag = button.querySelector(".copy-tag");
      const prevTag = tag ? tag.textContent : null;
      const textSpan = button.querySelector("span");
      const prevText = textSpan ? textSpan.textContent : null;

      if (tag) {
        tag.textContent = "Copied!";
      } else if (textSpan) {
        textSpan.textContent = "Copied!";
      }

      window.setTimeout(() => {
        button.classList.remove("copied");
        if (tag && prevTag !== null) tag.textContent = prevTag;
        else if (!tag && textSpan && prevText !== null) textSpan.textContent = prevText;
      }, 1500);
    }
  }

  function bindEvents() {
    document.getElementById("toggle-btn").addEventListener("click", togglePolling);
    document.getElementById("refresh-btn").addEventListener("click", () => {
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      fetchStats();
    });

    document.addEventListener("click", (event) => {
      const btn = event.target.closest(".copy-hassh");
      if (btn) {
        copyHassh(btn);
      }
    });

    const timelineContainer = document.getElementById("timeline-chart");
    timelineContainer.addEventListener("mousemove", (event) => {
      const group = event.target.closest(".timeline-bar-group");
      if (!group) {
        hideTimelineTooltip();
        return;
      }
      const idx = Number(group.dataset.idx);
      if (Number.isInteger(idx)) {
        showTimelineTooltip(idx, event.clientX, event.clientY);
      }
    });
    timelineContainer.addEventListener("mouseleave", hideTimelineTooltip);
    timelineContainer.addEventListener("focusin", (event) => {
      const group = event.target.closest(".timeline-bar-group");
      if (!group) return;
      const idx = Number(group.dataset.idx);
      const rect = group.getBoundingClientRect();
      if (Number.isInteger(idx)) {
        showTimelineTooltip(idx, rect.left + rect.width / 2, rect.top + 16);
      }
    });
    timelineContainer.addEventListener("focusout", (event) => {
      if (!timelineContainer.contains(event.relatedTarget)) {
        hideTimelineTooltip();
      }
    });
  }

  async function init() {
    bindEvents();
    activeConfig = await resolveConfig();
    updateStatusControls("ok");
    await fetchStats();
  }

  document.addEventListener("DOMContentLoaded", init);
})();

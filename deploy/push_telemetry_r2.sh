#!/usr/bin/env bash
# ==============================================================================
# Export Sanitized NDR Telemetry Snapshot & Push to Cloudflare R2
#
# Generates a sanitized JSON snapshot via pipeline/live_dashboard.py --export-json,
# verifies zero raw filesystem paths are exposed, and uploads to Cloudflare R2
# using `wrangler r2 object put ... --remote`.
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

R2_BUCKET="${R2_BUCKET:-}"
R2_OBJECT_KEY="${R2_OBJECT_KEY:-live.json}"
COWRIE_PATH="${COWRIE_PATH:-}"
ZEEK_PATH="${ZEEK_PATH:-}"
SNAPSHOT_PATH="${SNAPSHOT_PATH:-output/live_snapshot.json}"
R2_CACHE_CONTROL="${R2_CACHE_CONTROL:-public, max-age=30}"
PYTHON_BIN="${PYTHON_BIN:-}"
NO_GEOIP="${NO_GEOIP:-}"
DRY_RUN="${DRY_RUN:-0}"
PRETTY="${PRETTY:-0}"
LIMIT="${LIMIT:-}"

usage() {
    cat <<'EOF'
Usage: deploy/push_telemetry_r2.sh [OPTIONS]

Generate a sanitized telemetry JSON snapshot and upload it to Cloudflare R2.

Options:
  --bucket NAME          Cloudflare R2 bucket name (env: R2_BUCKET)
  --key KEY              R2 object key (default: live.json, env: R2_OBJECT_KEY)
  --cowrie PATH          Cowrie JSON log file or directory (env: COWRIE_PATH)
  --zeek PATH            Zeek conn.log file or directory (env: ZEEK_PATH)
  --snapshot PATH        Local snapshot output path (default: output/live_snapshot.json, env: SNAPSHOT_PATH)
  --cache-control VAL    Cache-Control header (default: "public, max-age=30", env: R2_CACHE_CONTROL)
  --python PATH          Python executable path (env: PYTHON_BIN)
  --limit N              Max recent flows in payload (env: LIMIT)
  --no-geoip             Skip external GeoIP lookups (env: NO_GEOIP=1; default on in --dry-run)
  --geoip                Enable GeoIP lookups even during --dry-run
  --pretty               Pretty-print exported JSON snapshot (env: PRETTY=1)
  --dry-run              Generate & validate local snapshot and print wrangler command without uploading (env: DRY_RUN=1)
  -h, --help             Show this help message
EOF
}

GEOIP_EXPLICIT=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --bucket)
            [[ $# -ge 2 ]] || { echo "ERROR: --bucket requires a value" >&2; exit 1; }
            R2_BUCKET="$2"
            shift 2
            ;;
        --key)
            [[ $# -ge 2 ]] || { echo "ERROR: --key requires a value" >&2; exit 1; }
            R2_OBJECT_KEY="$2"
            shift 2
            ;;
        --cowrie)
            [[ $# -ge 2 ]] || { echo "ERROR: --cowrie requires a value" >&2; exit 1; }
            COWRIE_PATH="$2"
            shift 2
            ;;
        --zeek)
            [[ $# -ge 2 ]] || { echo "ERROR: --zeek requires a value" >&2; exit 1; }
            ZEEK_PATH="$2"
            shift 2
            ;;
        --snapshot)
            [[ $# -ge 2 ]] || { echo "ERROR: --snapshot requires a value" >&2; exit 1; }
            SNAPSHOT_PATH="$2"
            shift 2
            ;;
        --cache-control)
            [[ $# -ge 2 ]] || { echo "ERROR: --cache-control requires a value" >&2; exit 1; }
            R2_CACHE_CONTROL="$2"
            shift 2
            ;;
        --python)
            [[ $# -ge 2 ]] || { echo "ERROR: --python requires a value" >&2; exit 1; }
            PYTHON_BIN="$2"
            shift 2
            ;;
        --limit)
            [[ $# -ge 2 ]] || { echo "ERROR: --limit requires a value" >&2; exit 1; }
            LIMIT="$2"
            shift 2
            ;;
        --no-geoip)
            NO_GEOIP="1"
            GEOIP_EXPLICIT="1"
            shift
            ;;
        --geoip)
            NO_GEOIP="0"
            GEOIP_EXPLICIT="1"
            shift
            ;;
        --pretty)
            PRETTY="1"
            shift
            ;;
        --dry-run)
            DRY_RUN="1"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "ERROR: Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

detect_python() {
    if [[ -n "${PYTHON_BIN}" ]]; then
        echo "${PYTHON_BIN}"
        return 0
    fi
    if [[ -x "${REPO_ROOT}/.venv/Scripts/python.exe" ]]; then
        echo "${REPO_ROOT}/.venv/Scripts/python.exe"
        return 0
    fi
    if [[ -x "${REPO_ROOT}/.venv/bin/python" ]]; then
        echo "${REPO_ROOT}/.venv/bin/python"
        return 0
    fi
    if command -v python3 >/dev/null 2>&1; then
        command -v python3
        return 0
    fi
    if command -v python >/dev/null 2>&1; then
        command -v python
        return 0
    fi
    echo "ERROR: No Python interpreter found. Set PYTHON_BIN or create .venv." >&2
    exit 1
}

PYTHON_BIN="$(detect_python)"

to_py_path() {
    local p="$1"
    if [[ "${PYTHON_BIN}" == *.exe ]]; then
        if command -v wslpath >/dev/null 2>&1; then
            wslpath -w "${p}"
            return 0
        elif command -v cygpath >/dev/null 2>&1; then
            cygpath -w "${p}"
            return 0
        fi
    fi
    echo "${p}"
}

cd "${REPO_ROOT}"

if [[ -z "${COWRIE_PATH}" ]]; then
    if [[ -e "raw_data/cowrie" ]]; then
        COWRIE_PATH="raw_data/cowrie"
    elif [[ -f "raw_data/cowrie.json" ]]; then
        COWRIE_PATH="raw_data/cowrie.json"
    elif [[ "${DRY_RUN}" == "1" ]]; then
        COWRIE_PATH="sample_data/mock_cowrie.json"
    else
        echo "ERROR: No Cowrie logs found at raw_data/cowrie or raw_data/cowrie.json. Set COWRIE_PATH or --cowrie." >&2
        exit 1
    fi
fi

if [[ -z "${ZEEK_PATH}" ]]; then
    if [[ -e "raw_data/zeek" ]]; then
        ZEEK_PATH="raw_data/zeek"
    elif [[ -d "raw_data" ]] && { [[ -f "raw_data/conn.log" ]] || compgen -G "raw_data/conn.*.log*" >/dev/null; }; then
        ZEEK_PATH="raw_data"
    elif [[ "${DRY_RUN}" == "1" ]]; then
        ZEEK_PATH="sample_data/mock_conn.log"
    else
        echo "ERROR: No Zeek logs found in raw_data/zeek or raw_data/. Set ZEEK_PATH or --zeek." >&2
        exit 1
    fi
fi

if [[ "${DRY_RUN}" == "1" && -z "${GEOIP_EXPLICIT}" && -z "${NO_GEOIP}" ]]; then
    NO_GEOIP="1"
fi

COWRIE_PY="$(to_py_path "${COWRIE_PATH}")"
ZEEK_PY="$(to_py_path "${ZEEK_PATH}")"
SNAPSHOT_PY="$(to_py_path "${SNAPSHOT_PATH}")"

EXPORT_ARGS=(
    pipeline/live_dashboard.py
    --cowrie "${COWRIE_PY}"
    --zeek "${ZEEK_PY}"
    --export-json "${SNAPSHOT_PY}"
)
if [[ "${NO_GEOIP}" == "1" ]]; then
    EXPORT_ARGS+=(--no-geoip)
fi
if [[ "${PRETTY}" == "1" ]]; then
    EXPORT_ARGS+=(--pretty)
fi
if [[ -n "${LIMIT}" ]]; then
    EXPORT_ARGS+=(--limit "${LIMIT}")
fi

echo "Exporting telemetry snapshot to ${SNAPSHOT_PATH}..."
"${PYTHON_BIN}" "${EXPORT_ARGS[@]}"

# Validate exported JSON and confirm zero raw filesystem paths leak into payload
"${PYTHON_BIN}" -c '
import json, sys
from pathlib import Path

snapshot_path, cowrie_arg, zeek_arg = sys.argv[1], sys.argv[2], sys.argv[3]
text = Path(snapshot_path).read_text(encoding="utf-8")
data = json.loads(text)
if not isinstance(data, dict):
    raise SystemExit("ERROR: Exported snapshot must be a JSON object")

for key in ("total_flows", "class_counts", "source_info", "recent_flows"):
    if key not in data:
        raise SystemExit(f"ERROR: Exported snapshot missing required key: {key}")

source_info = data["source_info"]
if not isinstance(source_info, dict) or "cowrie" in source_info or "zeek" in source_info:
    raise SystemExit("ERROR: source_info must be sanitized and must not contain raw cowrie/zeek path keys")

forbidden_literals = set()
for raw in (cowrie_arg, zeek_arg):
    if not raw:
        continue
    p = Path(raw)
    if "/" in raw or "\\" in raw or "." in p.name:
        forbidden_literals.add(raw)
        forbidden_literals.add(raw.replace("\\", "/"))
        forbidden_literals.add(str(p.resolve()))
        forbidden_literals.add(str(p.resolve()).replace("\\", "/"))
    if p.is_file() and p.name:
        forbidden_literals.add(p.name)

serialized = json.dumps(data)
for literal in forbidden_literals:
    if literal and literal in serialized:
        raise SystemExit(f"ERROR: Raw filesystem path leaked into snapshot JSON: {literal}")

tf = data["total_flows"]
mode = source_info.get("mode", "unknown")
print(f"Validated snapshot: total_flows={tf} mode={mode}")
' "${SNAPSHOT_PY}" "${COWRIE_PY}" "${ZEEK_PY}"

EFFECTIVE_BUCKET="${R2_BUCKET:-}"
if [[ -z "${EFFECTIVE_BUCKET}" ]]; then
    if [[ "${DRY_RUN}" == "1" ]]; then
        EFFECTIVE_BUCKET="ndr-telemetry"
    else
        echo "ERROR: R2_BUCKET is required for live upload (set R2_BUCKET or pass --bucket)." >&2
        exit 1
    fi
fi

WRANGLER_ARGS=(
    wrangler r2 object put "${EFFECTIVE_BUCKET}/${R2_OBJECT_KEY}"
    --file "${SNAPSHOT_PATH}"
    --content-type "application/json"
    --cache-control "${R2_CACHE_CONTROL}"
    --remote
)

if [[ "${DRY_RUN}" == "1" ]]; then
    printf '[DRY-RUN] Command: npx'
    printf ' %q' "${WRANGLER_ARGS[@]}"
    printf '\n'
    exit 0
fi

if ! command -v npx >/dev/null 2>&1; then
    echo "ERROR: npx not found. Install Node.js (with Wrangler) to upload to R2." >&2
    exit 1
fi

echo "Uploading ${SNAPSHOT_PATH} to r2://${EFFECTIVE_BUCKET}/${R2_OBJECT_KEY}..."
exec npx "${WRANGLER_ARGS[@]}"

#!/usr/bin/env bash
# ==============================================================================
# Publish Static NDR Dashboard to Cloudflare Pages
#
# Parameterized entirely via environment variables and CLI flags (no secrets).
# When TELEMETRY_URL is set, stages a temporary copy of web/. (including
# _headers) and rewrites staged config.json via Python without mutating git
# tracked files.
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

CF_PAGES_PROJECT="${CF_PAGES_PROJECT:-ndr-capstone}"
CF_PAGES_BRANCH="${CF_PAGES_BRANCH:-}"
WEB_DIR="${WEB_DIR:-web}"
TELEMETRY_URL="${TELEMETRY_URL:-}"
PYTHON_BIN="${PYTHON_BIN:-}"
DRY_RUN="${DRY_RUN:-0}"

usage() {
    cat <<'EOF'
Usage: deploy/publish_pages.sh [OPTIONS]

Deploy the static dashboard in web/ to Cloudflare Pages.

Options:
  --project NAME         Cloudflare Pages project name (default: ndr-capstone, env: CF_PAGES_PROJECT)
  --branch NAME          Target branch name for Pages deploy (env: CF_PAGES_BRANCH)
  --web-dir PATH         Path to static web assets directory (default: web, env: WEB_DIR)
  --telemetry-url URL    Override telemetryUrl in a staged copy of config.json (env: TELEMETRY_URL)
  --python PATH          Python executable path (env: PYTHON_BIN)
  --dry-run              Validate assets and print wrangler command without deploying (env: DRY_RUN=1)
  -h, --help             Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --project)
            [[ $# -ge 2 ]] || { echo "ERROR: --project requires a value" >&2; exit 1; }
            CF_PAGES_PROJECT="$2"
            shift 2
            ;;
        --branch)
            [[ $# -ge 2 ]] || { echo "ERROR: --branch requires a value" >&2; exit 1; }
            CF_PAGES_BRANCH="$2"
            shift 2
            ;;
        --web-dir)
            [[ $# -ge 2 ]] || { echo "ERROR: --web-dir requires a value" >&2; exit 1; }
            WEB_DIR="$2"
            shift 2
            ;;
        --telemetry-url)
            [[ $# -ge 2 ]] || { echo "ERROR: --telemetry-url requires a value" >&2; exit 1; }
            TELEMETRY_URL="$2"
            shift 2
            ;;
        --python)
            [[ $# -ge 2 ]] || { echo "ERROR: --python requires a value" >&2; exit 1; }
            PYTHON_BIN="$2"
            shift 2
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

if [[ "${WEB_DIR}" != /* && ! "${WEB_DIR}" =~ ^[A-Za-z]:[\\/] ]]; then
    RESOLVED_WEB_DIR="${REPO_ROOT}/${WEB_DIR}"
else
    RESOLVED_WEB_DIR="${WEB_DIR}"
fi

if [[ ! -d "${RESOLVED_WEB_DIR}" ]]; then
    echo "ERROR: Web directory not found: ${RESOLVED_WEB_DIR}" >&2
    exit 1
fi

for required_file in index.html styles.css app.js config.json; do
    if [[ ! -f "${RESOLVED_WEB_DIR}/${required_file}" ]]; then
        echo "ERROR: Missing required static asset: ${RESOLVED_WEB_DIR}/${required_file}" >&2
        exit 1
    fi
done

if [[ ! -f "${RESOLVED_WEB_DIR}/_headers" ]]; then
    echo "WARNING: ${RESOLVED_WEB_DIR}/_headers not found; Cloudflare Pages custom headers will not be applied." >&2
fi

# Validate config.json syntax via Python (never jq)
"${PYTHON_BIN}" -c '
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    data = json.load(fh)
if not isinstance(data, dict):
    raise SystemExit("config.json must be a JSON object")
' "$(to_py_path "${RESOLVED_WEB_DIR}/config.json")"

STAGE_DIR=""
cleanup() {
    if [[ -n "${STAGE_DIR}" && -d "${STAGE_DIR}" ]]; then
        rm -rf "${STAGE_DIR}"
    fi
}
trap cleanup EXIT

DEPLOY_DIR="${RESOLVED_WEB_DIR}"
if [[ -n "${TELEMETRY_URL}" ]]; then
    STAGE_DIR="$(mktemp -d)"
    cp -R "${RESOLVED_WEB_DIR}/." "${STAGE_DIR}/"
    STAGE_CFG_PY="$(to_py_path "${STAGE_DIR}/config.json")"
    "${PYTHON_BIN}" -c '
import json, sys
cfg_path, telemetry_url = sys.argv[1], sys.argv[2]
with open(cfg_path, "r", encoding="utf-8") as fh:
    data = json.load(fh)
if not isinstance(data, dict):
    data = {}
data["telemetryUrl"] = telemetry_url
data.setdefault("refreshSeconds", 60)
data["mode"] = "static"
with open(cfg_path, "w", encoding="utf-8") as fh:
    json.dump(data, fh, indent=2)
    fh.write("\n")
' "${STAGE_CFG_PY}" "${TELEMETRY_URL}"

    "${PYTHON_BIN}" -c '
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    data = json.load(fh)
assert data["telemetryUrl"] == sys.argv[2], "Failed to verify staged telemetryUrl"
' "${STAGE_CFG_PY}" "${TELEMETRY_URL}"

    DEPLOY_DIR="${STAGE_DIR}"
fi

WRANGLER_ARGS=(
    wrangler pages deploy "${DEPLOY_DIR}"
    --project-name "${CF_PAGES_PROJECT}"
)
if [[ -n "${CF_PAGES_BRANCH}" ]]; then
    WRANGLER_ARGS+=(--branch "${CF_PAGES_BRANCH}")
fi

if [[ "${DRY_RUN}" == "1" ]]; then
    echo "[DRY-RUN] Validated static assets in ${RESOLVED_WEB_DIR}"
    if [[ -n "${STAGE_DIR}" ]]; then
        echo "[DRY-RUN] Staged temporary deploy directory with TELEMETRY_URL=${TELEMETRY_URL}"
    fi
    printf '[DRY-RUN] Command: npx'
    printf ' %q' "${WRANGLER_ARGS[@]}"
    printf '\n'
    exit 0
fi

if ! command -v npx >/dev/null 2>&1; then
    echo "ERROR: npx not found. Install Node.js (with Wrangler) to deploy." >&2
    exit 1
fi

echo "Deploying ${DEPLOY_DIR} to Cloudflare Pages project '${CF_PAGES_PROJECT}'..."
exec npx "${WRANGLER_ARGS[@]}"

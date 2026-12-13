#!/usr/bin/env bash
# ==============================================================================
# Idempotent Systemd Timer Installer for 24/7 EC2 -> Cloudflare R2 Telemetry
#
# Installs `deploy/ec2_export_r2.py` (stdlib-only, <25 MB RAM) as a low-priority
# systemd oneshot service guarded by `flock` and scheduled via a systemd timer.
# Stores R2 credentials in a chmod 600 env file owned by the service user
# (unreadable by the `cowrie` honeypot user). Makes zero firewall/SSH changes.
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EXPORTER_SRC="${SCRIPT_DIR}/ec2_export_r2.py"

INTERVAL_MINUTES="${INTERVAL_MINUTES:-5}"
SERVICE_USER="${SERVICE_USER:-ubuntu}"
INSTALL_DIR="${INSTALL_DIR:-/opt/ndr-exporter}"
ENV_FILE="${ENV_FILE:-/etc/ndr-exporter/r2.env}"
COWRIE_PATH="${COWRIE_PATH:-/home/cowrie/cowrie/var/log/cowrie}"
ZEEK_PATH="${ZEEK_PATH:-/opt/zeek/logs}"
NO_GEOIP="${NO_GEOIP:-0}"
UNINSTALL="${UNINSTALL:-0}"
DRY_RUN="${DRY_RUN:-0}"

SERVICE_NAME="ndr-r2-exporter.service"
TIMER_NAME="ndr-r2-exporter.timer"
SERVICE_PATH="/etc/systemd/system/${SERVICE_NAME}"
TIMER_PATH="/etc/systemd/system/${TIMER_NAME}"
LOCK_PATH="/run/lock/ndr-r2-exporter.lock"

usage() {
    cat <<'EOF'
Usage: sudo bash deploy/install_ec2_r2_timer.sh [OPTIONS]

Install or update a 24/7 systemd timer that runs deploy/ec2_export_r2.py on EC2.

Options:
  --interval MINUTES     Timer interval in minutes (default: 5)
  --user USER            System user to run the exporter (default: ubuntu)
  --install-dir DIR      Install directory for exporter script (default: /opt/ndr-exporter)
  --env-file PATH        Path to chmod 600 R2 credentials file (default: /etc/ndr-exporter/r2.env)
  --cowrie PATH          Cowrie log file or directory (default: /home/cowrie/cowrie/var/log/cowrie)
  --zeek PATH            Zeek log file or directory (default: /opt/zeek/logs)
  --no-geoip             Disable external GeoIP lookups in the scheduled service
  --uninstall            Stop/disable timer and remove systemd unit files
  --dry-run              Print planned files and commands without modifying the system
  -h, --help             Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --interval)
            [[ $# -ge 2 ]] || { echo "ERROR: --interval requires a value" >&2; exit 1; }
            INTERVAL_MINUTES="$2"
            shift 2
            ;;
        --user)
            [[ $# -ge 2 ]] || { echo "ERROR: --user requires a value" >&2; exit 1; }
            SERVICE_USER="$2"
            shift 2
            ;;
        --install-dir)
            [[ $# -ge 2 ]] || { echo "ERROR: --install-dir requires a value" >&2; exit 1; }
            INSTALL_DIR="$2"
            shift 2
            ;;
        --env-file)
            [[ $# -ge 2 ]] || { echo "ERROR: --env-file requires a value" >&2; exit 1; }
            ENV_FILE="$2"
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
        --no-geoip)
            NO_GEOIP="1"
            shift
            ;;
        --uninstall)
            UNINSTALL="1"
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

if ! [[ "${INTERVAL_MINUTES}" =~ ^[1-9][0-9]*$ ]]; then
    echo "ERROR: --interval must be a positive integer (got: ${INTERVAL_MINUTES})" >&2
    exit 1
fi

if [[ "${UNINSTALL}" != "1" ]] && [[ ! -f "${EXPORTER_SRC}" ]]; then
    echo "ERROR: Exporter script not found at ${EXPORTER_SRC}" >&2
    exit 1
fi

GEOIP_FLAG=""
if [[ "${NO_GEOIP}" == "1" ]]; then
    GEOIP_FLAG=" --no-geoip"
fi

ENV_DIR="$(dirname "${ENV_FILE}")"
EXPORTER_DEST="${INSTALL_DIR}/ec2_export_r2.py"
GEOIP_CACHE_PATH="/var/cache/ndr-exporter/geoip_cache.json"

render_service_unit() {
    cat <<EOF
[Unit]
Description=NDR Stdlib-Only Telemetry Exporter to Cloudflare R2
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=${SERVICE_USER}
Group=${SERVICE_USER}
EnvironmentFile=${ENV_FILE}
ExecStart=/usr/bin/flock -n ${LOCK_PATH} /usr/bin/python3 ${EXPORTER_DEST} --cowrie ${COWRIE_PATH} --zeek ${ZEEK_PATH} --geoip-cache ${GEOIP_CACHE_PATH}${GEOIP_FLAG}
Nice=15
IOSchedulingClass=idle
MemoryMax=128M
NoNewPrivileges=true
PrivateTmp=true
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF
}

render_timer_unit() {
    cat <<EOF
[Unit]
Description=Run NDR R2 Telemetry Exporter every ${INTERVAL_MINUTES} minutes

[Timer]
OnBootSec=1min
OnUnitActiveSec=${INTERVAL_MINUTES}min
RandomizedDelaySec=15s
Persistent=true
Unit=${SERVICE_NAME}

[Install]
WantedBy=timers.target
EOF
}

render_env_template() {
    cat <<'EOF'
# Cloudflare R2 S3-compatible credentials for ndr-r2-exporter.service
# Permissions must remain chmod 600 owned by the service user (never cowrie).
# Create a least-privilege R2 API Token with Object Read & Write scoped ONLY to `ndr-telemetry`.
R2_ACCOUNT_ID=
R2_ACCESS_KEY_ID=
R2_SECRET_ACCESS_KEY=
R2_BUCKET=ndr-telemetry
R2_OBJECT_KEY=live.json
R2_CACHE_CONTROL=public, max-age=30
EOF
}

if [[ "${DRY_RUN}" == "1" ]]; then
    if [[ "${UNINSTALL}" == "1" ]]; then
        echo "[dry-run] Would stop/disable ${TIMER_NAME} and ${SERVICE_NAME}, remove ${SERVICE_PATH} and ${TIMER_PATH}, and run systemctl daemon-reload."
        echo "[dry-run] Would preserve ${ENV_FILE} and ${GEOIP_CACHE_PATH} (remove manually if desired)."
        exit 0
    fi
    echo "[dry-run] Would install ${EXPORTER_SRC} -> ${EXPORTER_DEST}"
    echo "[dry-run] Would ensure ${ENV_DIR} (0700 ${SERVICE_USER}:${SERVICE_USER}) and ${ENV_FILE} (0600 ${SERVICE_USER}:${SERVICE_USER})"
    echo "[dry-run] Would ensure $(dirname "${GEOIP_CACHE_PATH}") (0750 ${SERVICE_USER}:${SERVICE_USER})"
    echo "--- ${SERVICE_PATH} ---"
    render_service_unit
    echo "--- ${TIMER_PATH} ---"
    render_timer_unit
    exit 0
fi

if [[ "${EUID}" -ne 0 ]]; then
    echo "ERROR: Please run as root (e.g., sudo bash $0)" >&2
    exit 1
fi

if [[ "${UNINSTALL}" == "1" ]]; then
    systemctl disable --now "${TIMER_NAME}" >/dev/null 2>&1 || true
    systemctl stop "${SERVICE_NAME}" >/dev/null 2>&1 || true
    rm -f "${TIMER_PATH}" "${SERVICE_PATH}"
    systemctl daemon-reload
    echo "Uninstalled ${TIMER_NAME} and ${SERVICE_NAME}."
    echo "Credentials file (${ENV_FILE}) was preserved; remove manually if no longer needed."
    exit 0
fi

if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
    echo "ERROR: System user '${SERVICE_USER}' does not exist." >&2
    exit 1
fi

install -d -m 0755 "${INSTALL_DIR}"
install -m 0755 "${EXPORTER_SRC}" "${EXPORTER_DEST}"

install -d -m 0750 -o "${SERVICE_USER}" -g "${SERVICE_USER}" "$(dirname "${GEOIP_CACHE_PATH}")"
install -d -m 0700 -o "${SERVICE_USER}" -g "${SERVICE_USER}" "${ENV_DIR}"

if [[ ! -f "${ENV_FILE}" ]]; then
    render_env_template >"${ENV_FILE}"
    chown "${SERVICE_USER}:${SERVICE_USER}" "${ENV_FILE}"
    chmod 0600 "${ENV_FILE}"
    echo "Created R2 credentials template at ${ENV_FILE} (chmod 600, owner ${SERVICE_USER})."
else
    chown "${SERVICE_USER}:${SERVICE_USER}" "${ENV_FILE}"
    chmod 0600 "${ENV_FILE}"
    echo "Preserved existing ${ENV_FILE} (enforced chmod 600, owner ${SERVICE_USER})."
fi

render_service_unit >"${SERVICE_PATH}"
chmod 0644 "${SERVICE_PATH}"

render_timer_unit >"${TIMER_PATH}"
chmod 0644 "${TIMER_PATH}"

systemctl daemon-reload
systemctl enable --now "${TIMER_NAME}"

echo "Installed and enabled ${TIMER_NAME} (every ${INTERVAL_MINUTES} min, user=${SERVICE_USER})."
echo "Next steps:"
echo "  1. Populate ${ENV_FILE} with your least-privilege R2_ACCOUNT_ID, R2_ACCESS_KEY_ID, and R2_SECRET_ACCESS_KEY."
echo "  2. Test manually: sudo -u ${SERVICE_USER} bash -c 'set -a && source ${ENV_FILE} && python3 ${EXPORTER_DEST} --cowrie ${COWRIE_PATH} --zeek ${ZEEK_PATH} --dry-run'"
echo "  3. Trigger a live push: sudo systemctl start ${SERVICE_NAME}"
echo "  4. Check status/logs: systemctl list-timers ${TIMER_NAME} && journalctl -u ${SERVICE_NAME} -n 30 --no-pager"

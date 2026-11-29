#!/usr/bin/env bash
# ==============================================================================
# Idempotent AWS Ubuntu 22.04 / 24.04 Setup Script
# Project: Network Detection and Response (NDR) & Encrypted Botnet Fingerprinting
#
# Components:
#   1. Moves administrative SSH to TCP 22222 (including Ubuntu 24.04 ssh.socket)
#   2. Enforces strict UFW ingress & egress lockdown (DNS, NTP, HTTP/S updates)
#   3. Installs Cowrie SSH Honeypot (port 2222) + iptables 22 -> 2222 redirect
#   4. Installs Zeek NDR Sensor + HASSH fingerprinting on primary interface
# ==============================================================================

set -euo pipefail

ADMIN_SSH_PORT="22222"
COWRIE_SSH_PORT="2222"
COWRIE_USER="cowrie"
COWRIE_DIR="/home/${COWRIE_USER}/cowrie"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

log() {
    echo "[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] [NDR-SETUP] $*"
}

if [[ "${EUID}" -ne 0 ]]; then
    echo "ERROR: Please run as root (e.g., sudo bash $0)" >&2
    exit 1
fi

# ------------------------------------------------------------------------------
# 1. OS & Network Interface Detection
# ------------------------------------------------------------------------------
if [[ ! -f /etc/os-release ]]; then
    echo "ERROR: /etc/os-release not found. Ubuntu 22.04 or 24.04 required." >&2
    exit 1
fi

# shellcheck source=/dev/null
source /etc/os-release
if [[ "${ID:-}" != "ubuntu" ]] || [[ "${VERSION_ID:-}" != "22.04" && "${VERSION_ID:-}" != "24.04" ]]; then
    echo "ERROR: Unsupported OS (${ID:-unknown} ${VERSION_ID:-unknown}). Ubuntu 22.04 or 24.04 required." >&2
    exit 1
fi

PRIMARY_IFACE="${NDR_INTERFACE:-$(ip -o -4 route show to default | awk '{print $5}' | head -n1 || true)}"
if [[ -z "${PRIMARY_IFACE}" ]]; then
    if ip link show ens5 >/dev/null 2>&1; then
        PRIMARY_IFACE="ens5"
    else
        PRIMARY_IFACE="eth0"
    fi
fi
log "Detected Ubuntu ${VERSION_ID} with primary interface: ${PRIMARY_IFACE}"

# ------------------------------------------------------------------------------
# 1b. Provision 2 GB Swap Safety Net (Protects 1 GB RAM t2/t3.micro Instances)
# ------------------------------------------------------------------------------
if ! swapon --show | grep -q '/swapfile'; then
    if [[ ! -f /swapfile ]]; then
        log "Creating 2G /swapfile to prevent OOM under Zeek/Cowrie traffic spikes..."
        fallocate -l 2G /swapfile || dd if=/dev/zero of=/swapfile bs=1M count=2048 status=none
        chmod 600 /swapfile
        mkswap /swapfile >/dev/null
    fi
    swapon /swapfile
fi
if ! grep -q '^/swapfile ' /etc/fstab; then
    echo '/swapfile none swap sw 0 0' >>/etc/fstab
fi

# ------------------------------------------------------------------------------
# 2. System Packages & Dependencies
# ------------------------------------------------------------------------------
export DEBIAN_FRONTEND=noninteractive
log "Updating apt cache and installing base dependencies..."
apt-get update -qq
apt-get install -y -qq \
    apt-transport-https \
    ca-certificates \
    curl \
    gnupg \
    git \
    python3 \
    python3-venv \
    python3-dev \
    python3-pip \
    libssl-dev \
    libffi-dev \
    build-essential \
    authbind \
    ufw

# ------------------------------------------------------------------------------
# 3. Reconfigure Administrative SSH to Port 22222
# ------------------------------------------------------------------------------
log "Configuring administrative SSH on port ${ADMIN_SSH_PORT}..."
mkdir -p /etc/ssh/sshd_config.d
cat <<EOF >/etc/ssh/sshd_config.d/99-ndr-admin.conf
# Managed by setup_aws_ndr.sh
Port ${ADMIN_SSH_PORT}
PasswordAuthentication no
PermitRootLogin prohibit-password
EOF

# Ubuntu 24.04 uses systemd socket activation (ssh.socket) bound to port 22 by default
if systemctl list-unit-files 'ssh.socket' --no-legend 2>/dev/null | grep -q 'ssh\.socket'; then
    log "Disabling ssh.socket so ssh.service honors Port ${ADMIN_SSH_PORT}..."
    systemctl stop ssh.socket || true
    systemctl disable ssh.socket || true
    systemctl enable ssh.service || true
fi

mkdir -p /run/sshd
chmod 0755 /run/sshd
sshd -t
systemctl restart ssh

if ! ss -tln | grep -qE ":${ADMIN_SSH_PORT}\b"; then
    echo "ERROR: sshd is NOT listening on port ${ADMIN_SSH_PORT}; aborting before redirect to avoid lockout." >&2
    exit 1
fi
log "Verified sshd is listening on port ${ADMIN_SSH_PORT}."

# ------------------------------------------------------------------------------
# 4. Strict UFW Egress Lockdown & Ingress Rules
# ------------------------------------------------------------------------------
log "Configuring UFW firewall (strict egress lockdown)..."
ufw --force reset >/dev/null
ufw default deny incoming
ufw default deny outgoing

# Ingress: Admin SSH (22222) and Honeypot SSH (22 + redirected 2222)
ufw allow "${ADMIN_SSH_PORT}/tcp" comment "Admin SSH"
ufw allow 22/tcp comment "Cowrie Honeypot SSH"
ufw allow "${COWRIE_SSH_PORT}/tcp" comment "Cowrie Redirected SSH (PREROUTING 22->2222)"

# Egress: Only DNS, NTP, and HTTP/HTTPS for OS updates & Zeek packages
ufw allow out 53/udp comment "DNS UDP"
ufw allow out 53/tcp comment "DNS TCP"
ufw allow out 123/udp comment "NTP"
ufw allow out 80/tcp comment "APT HTTP updates"
ufw allow out 443/tcp comment "APT/GitHub HTTPS updates"

ufw --force enable
ufw status verbose

# ------------------------------------------------------------------------------
# 5. Install & Configure Cowrie Honeypot (Port 22 -> 2222)
# ------------------------------------------------------------------------------
if ! id -u "${COWRIE_USER}" >/dev/null 2>&1; then
    log "Creating dedicated '${COWRIE_USER}' user..."
    adduser --disabled-password --gecos "Cowrie Honeypot" "${COWRIE_USER}"
fi

if [[ ! -d "${COWRIE_DIR}/.git" ]]; then
    log "Cloning Cowrie repository..."
    su - "${COWRIE_USER}" -c "git clone https://github.com/cowrie/cowrie.git ${COWRIE_DIR}"
else
    log "Updating existing Cowrie repository..."
    su - "${COWRIE_USER}" -c "git -C ${COWRIE_DIR} pull --ff-only" || true
fi

if [[ ! -d "${COWRIE_DIR}/cowrie-env" ]]; then
    log "Creating Cowrie Python virtual environment..."
    su - "${COWRIE_USER}" -c "python3 -m venv ${COWRIE_DIR}/cowrie-env"
fi

log "Installing Cowrie Python dependencies..."
su - "${COWRIE_USER}" -c "${COWRIE_DIR}/cowrie-env/bin/pip install --upgrade pip -q"
su - "${COWRIE_USER}" -c "${COWRIE_DIR}/cowrie-env/bin/pip install -r ${COWRIE_DIR}/requirements.txt -q"
su - "${COWRIE_USER}" -c "${COWRIE_DIR}/cowrie-env/bin/pip install -e ${COWRIE_DIR} -q"

log "Writing Cowrie configuration..."
cat <<EOF >"${COWRIE_DIR}/etc/cowrie.cfg"
[honeypot]
hostname = srv-prod-01
log_path = var/log/cowrie

[ssh]
enabled = true
listen_endpoints = tcp:${COWRIE_SSH_PORT}:interface=0.0.0.0

[output_jsonlog]
enabled = true
logfile = \${honeypot:log_path}/cowrie.json
EOF
mkdir -p "${COWRIE_DIR}/var/log/cowrie" "${COWRIE_DIR}/var/run/cowrie"
chown -R "${COWRIE_USER}:${COWRIE_USER}" "${COWRIE_DIR}/var" "${COWRIE_DIR}/etc/cowrie.cfg"

# Idempotent iptables redirect from TCP 22 -> TCP 2222 + UFW native persistence
if ! iptables -t nat -C PREROUTING -i "${PRIMARY_IFACE}" -p tcp --dport 22 -j REDIRECT --to-port "${COWRIE_SSH_PORT}" 2>/dev/null; then
    log "Adding iptables redirect 22 -> ${COWRIE_SSH_PORT} on ${PRIMARY_IFACE}..."
    iptables -t nat -A PREROUTING -i "${PRIMARY_IFACE}" -p tcp --dport 22 -j REDIRECT --to-port "${COWRIE_SSH_PORT}"
fi

UFW_BEFORE_RULES="/etc/ufw/before.rules"
if ! grep -q "PREROUTING.*--dport 22 -j REDIRECT --to-port ${COWRIE_SSH_PORT}" "${UFW_BEFORE_RULES}"; then
    log "Persisting NAT redirect in ${UFW_BEFORE_RULES}..."
    tmp_rules="$(mktemp)"
    cat <<EOF >"${tmp_rules}"
*nat
:PREROUTING ACCEPT [0:0]
-A PREROUTING -i ${PRIMARY_IFACE} -p tcp --dport 22 -j REDIRECT --to-port ${COWRIE_SSH_PORT}
COMMIT

EOF
    cat "${UFW_BEFORE_RULES}" >>"${tmp_rules}"
    mv "${tmp_rules}" "${UFW_BEFORE_RULES}"
    chmod 640 "${UFW_BEFORE_RULES}"
fi

log "Creating systemd service for Cowrie..."
cat <<EOF >/etc/systemd/system/cowrie.service
[Unit]
Description=Cowrie SSH Honeypot
After=network-online.target
Wants=network-online.target

[Service]
Type=forking
User=${COWRIE_USER}
Group=${COWRIE_USER}
WorkingDirectory=${COWRIE_DIR}
Environment="PATH=${COWRIE_DIR}/cowrie-env/bin:/usr/local/bin:/usr/bin:/bin"
ExecStart=${COWRIE_DIR}/cowrie-env/bin/cowrie start
ExecStop=${COWRIE_DIR}/cowrie-env/bin/cowrie stop
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable cowrie.service
systemctl restart cowrie.service

# ------------------------------------------------------------------------------
# 6. Install & Configure Zeek + HASSH
# ------------------------------------------------------------------------------
ZEEK_REPO_OS="xUbuntu_${VERSION_ID}"
ZEEK_KEYRING="/usr/share/keyrings/zeek-archive-keyring.gpg"
ZEEK_LIST="/etc/apt/sources.list.d/zeek.list"

if [[ ! -f "${ZEEK_LIST}" ]]; then
    log "Adding Zeek apt repository for ${ZEEK_REPO_OS}..."
    curl -fsSL "https://download.opensuse.org/repositories/security:zeek/${ZEEK_REPO_OS}/Release.key" \
        | gpg --dearmor --yes -o "${ZEEK_KEYRING}"
    echo "deb [signed-by=${ZEEK_KEYRING}] https://download.opensuse.org/repositories/security:zeek/${ZEEK_REPO_OS}/ /" \
        >"${ZEEK_LIST}"
    apt-get update -qq
fi

log "Installing Zeek..."
apt-get install -y -qq zeek

export PATH="/opt/zeek/bin:${PATH}"
if ! grep -q '/opt/zeek/bin' /etc/profile.d/zeek.sh 2>/dev/null; then
    echo 'export PATH="/opt/zeek/bin:$PATH"' >/etc/profile.d/zeek.sh
fi

log "Installing HASSH Zeek package via zkg..."
/opt/zeek/bin/zkg autoconfig --force
/opt/zeek/bin/zkg install --force hassh

if [[ -f "${SCRIPT_DIR}/zeek_local.zeek" ]]; then
    log "Deploying zeek_local.zeek to /opt/zeek/share/zeek/site/local.zeek..."
    cp "${SCRIPT_DIR}/zeek_local.zeek" /opt/zeek/share/zeek/site/local.zeek
else
    log "WARNING: ${SCRIPT_DIR}/zeek_local.zeek not found; writing default local.zeek..."
    cat <<'EOF' >/opt/zeek/share/zeek/site/local.zeek
@load base/protocols/conn
@load base/protocols/ssh
@load packages/hassh
redef LogAscii::use_json = T;
redef LogAscii::json_timestamps = JSON::TS_ISO8601;
EOF
fi

log "Configuring Zeek node.cfg for interface ${PRIMARY_IFACE}..."
cat <<EOF >/opt/zeek/etc/node.cfg
[zeek]
type=standalone
host=localhost
interface=${PRIMARY_IFACE}
EOF

log "Deploying Zeek via zeekctl..."
/opt/zeek/bin/zeekctl deploy

cat <<'EOF' >/etc/systemd/system/zeek.service
[Unit]
Description=Zeek Passive NDR Sensor
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/opt/zeek/bin/zeekctl start
ExecStop=/opt/zeek/bin/zeekctl stop

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable zeek.service

log "NDR sensor setup complete!"
log "  - Admin SSH:  port ${ADMIN_SSH_PORT}"
log "  - Cowrie:     port 22 -> ${COWRIE_SSH_PORT} (logs: ${COWRIE_DIR}/var/log/cowrie/cowrie.json)"
log "  - Zeek:       interface ${PRIMARY_IFACE} (logs: /opt/zeek/logs/current/)"

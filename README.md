# Network Detection and Response (NDR) & Encrypted Botnet Fingerprinting

**Senior Capstone Project** — [`https://github.com/austinhttps/ndrcapstone`](https://github.com/austinhttps/ndrcapstone)

## Research Goal

On modern networks, defenders frequently cannot inspect packet payloads due to end-to-end encryption (SSH/TLS) or privacy constraints. This hybrid **build-and-study** system investigates whether automated malicious activity can be detected and classified **solely from encrypted network metadata** (packet timing, byte volumes, connection durations, and cryptographic handshake hashes) without inspecting decrypted payloads.

To obtain **100% verified ground-truth labels** for encrypted traffic research, the system runs two sensors simultaneously on an isolated cloud host:
1. **Decoy Layer (Cowrie Honeypot):** Attracts real-world automated botnets on TCP/22 and logs exact application-layer behavior (usernames, passwords, and post-login shell commands) to establish ground-truth labels.
2. **Passive NDR Sensor (Zeek + HASSH):** Captures raw encrypted flow metadata (`conn.log`) and SSH cryptographic handshake fingerprints (`ssh.log` / HASSH) on the host network interface.
3. **Offline Analysis & ML Pipeline (Python):** Correlates Cowrie ground-truth labels with Zeek encrypted metadata, anonymizes attacker IPs via SHA-256, trains a Random Forest classifier strictly on encrypted metadata features, and produces 300 DPI publication-ready charts.

---

## System Architecture

```mermaid
flowchart LR
    Internet((Internet Botnets)) -->|TCP 22 Encrypted SSH| SG[AWS Security Group\n22/tcp: 0.0.0.0/0\n22222/tcp: Admin IP]
    SG --> Host[Isolated Ubuntu EC2 Sensor\nUFW Egress Lockdown]

    subgraph Host [Cloud Sensor Node]
        direction TB
        IPT[iptables PREROUTING\n22 -> 2222] --> Cowrie[Cowrie Honeypot\ncowrie.json]
        NIC[Primary NIC eth0/ens5] --> Zeek[Zeek NDR + HASSH\nconn.log & ssh.log]
    end

    Cowrie -->|scp over TCP 22222| Local[Local Research Workstation]
    Zeek -->|scp over TCP 22222| Local

    subgraph Local [Offline ML & Visualization Pipeline]
        direction TB
        Corr[pipeline/correlate_logs.py\nIP + +/-5s Window + SHA-256] --> CSV[(output/labeled_flows.csv)]
        CSV --> Train[pipeline/train_classifier.py\nRandom Forest Metadata-Only]
        Train --> Metrics[(output/model_metrics.txt)]
        CSV --> Charts[pipeline/generate_charts.py\n300 DPI Research Figures]
        Metrics --> Charts
    end
```

---

## Repository Structure

```text
ndrcapstone/
├── deploy/
│   ├── setup_aws_ndr.sh       # Idempotent Ubuntu 22.04/24.04 setup (Cowrie + Zeek + UFW)
│   ├── docker-compose.yml     # Containerized deployment option for Cowrie + Zeek
│   └── zeek_local.zeek        # Zeek JSON logging & HASSH fingerprinting config
├── pipeline/
│   ├── correlate_logs.py      # Joins Cowrie + Zeek logs (+/-5s) & anonymizes IPs
│   ├── train_classifier.py    # Trains Random Forest strictly on encrypted metadata
│   ├── generate_charts.py     # Generates 300 DPI PNG figures in output/charts/
│   └── live_dashboard.py      # Real-time localhost web dashboard for live/sample flows
├── sample_data/
│   ├── mock_cowrie.json       # Synthetic Cowrie events (Scanner, BruteForce, Exploiter)
│   ├── mock_conn.log          # Synthetic Zeek conn.log JSON records
│   └── mock_ssh.log           # Synthetic Zeek ssh.log HASSH records
├── tests/
│   └── test_pipeline.py       # Unit tests for correlation, ML feature gating, and dashboard
├── LICENSE                    # MIT License
├── requirements.txt
├── .gitignore
└── README.md
```

---

## AWS Security Group Checklist

Before launching the EC2 sensor instance (Ubuntu 22.04 LTS or 24.04 LTS), configure the AWS Security Group inbound rules as follows:

| Type | Protocol | Port Range | Source | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| **Custom TCP** | TCP | `22222` | `<YOUR_PUBLIC_IP>/32` | Administrative SSH (replaces default port 22) |
| **SSH** | TCP | `22` | `0.0.0.0/0` | Cowrie Honeypot decoy listener |

> **Containment Note:** `deploy/setup_aws_ndr.sh` also enables **UFW strict egress lockdown** (`default deny outgoing`, allowing only DNS `53`, NTP `123`, and HTTP/HTTPS `80/443` for OS/Zeek updates) so compromised honeypot sessions cannot be abused to attack external targets.

---

## Cloud Deployment Guide

### Option A: Automated Ubuntu Setup (Recommended)

1. Copy the `deploy/` directory to your fresh Ubuntu EC2 instance (initially on port 22 before setup):
   ```bash
   scp -i /path/to/key.pem -r deploy/ ubuntu@<EC2_PUBLIC_IP>:~/deploy/
   ```
2. SSH into the instance and run the idempotent setup script:
   ```bash
   ssh -i /path/to/key.pem ubuntu@<EC2_PUBLIC_IP>
   sudo bash ~/deploy/setup_aws_ndr.sh
   ```
3. **Important:** After `setup_aws_ndr.sh` completes, administrative SSH is moved to **port 22222**. Reconnect and pull logs using `-p 22222` / `-P 22222`:
   ```bash
   ssh -i /path/to/key.pem -p 22222 ubuntu@<EC2_PUBLIC_IP>
   scp -i /path/to/key.pem -P 22222 ubuntu@<EC2_PUBLIC_IP>:/home/cowrie/cowrie/var/log/cowrie/cowrie.json ./raw_data/
   scp -i /path/to/key.pem -P 22222 ubuntu@<EC2_PUBLIC_IP>:/opt/zeek/logs/current/conn.log ./raw_data/
   scp -i /path/to/key.pem -P 22222 ubuntu@<EC2_PUBLIC_IP>:/opt/zeek/logs/current/ssh.log ./raw_data/
   ```

### Option B: Docker Compose

On a host where administrative SSH has already been moved to port `22222`:
```bash
cd deploy
NDR_INTERFACE=eth0 docker compose up -d
```

### Operational Hardening & Implementation Notes
- **UFW + `iptables PREROUTING` Ordering:** Because UFW's `INPUT` chain evaluates packets *after* `nat PREROUTING` rewrites destination port `22` to `2222`, `deploy/setup_aws_ndr.sh` explicitly allows both `22/tcp` and `2222/tcp` while keeping `default deny incoming`.
- **Ubuntu 24.04 `ssh.socket` Handling:** `deploy/setup_aws_ndr.sh` disables `ssh.socket` if present and verifies `sshd` is actively listening on `22222` before applying NAT redirects, preventing administrative lockout.
- **Fail-Fast HASSH Installation:** Both `setup_aws_ndr.sh` and `docker-compose.yml` run `zkg autoconfig` and `zkg install --force hassh` without suppressing errors so missing Zeek HASSH packages are caught immediately.
- **Docker Volume Safety:** `docker-compose.yml` uses a named `cowrie_etc` volume rather than a host bind mount so Cowrie's default `/cowrie/cowrie-git/etc` configuration files are preserved on fresh clones.
- **1 GB RAM EC2 Protection (2 GB Swap):** `deploy/setup_aws_ndr.sh` idempotently provisions a 2 GB `/swapfile` (persisted in `/etc/fstab`) so `t2.micro` / `t3.micro` instances do not OOM-kill Zeek or Cowrie during scan spikes.
- **Zeek Sentinel Handling:** `pipeline/correlate_logs.py` safely coerces Zeek's `"-"` unset sentinel and `None` numeric fields to `0`/`0.0` instead of failing on `float("-")`/`int("-")`.

---

## Research Methodology & MITRE ATT&CK Mapping

### Encrypted Metadata Features (Zero Payload Inspection)
The classifier is trained exclusively on flow-level metadata observable on encrypted channels:
- **Temporal & Volumetric:** `duration`, `orig_bytes`, `resp_bytes`, `orig_pkts`, `resp_pkts`
- **Engineered Ratios:** `bytes_per_packet`, `pkt_ratio` (`orig_pkts / resp_pkts`)
- **Cryptographic Handshake:** `hassh` (MD5 hash of client SSH key-exchange algorithms, ciphers, MACs, and compression)

Decrypted payloads, usernames, passwords, shell commands, and raw attacker IP addresses are **explicitly excluded** from the feature matrix. Attacker IPs are hashed with SHA-256 (`src_ip_hash`) during correlation.

### Ground-Truth Behavioral Classes & MITRE ATT&CK Mapping

| Ground-Truth Label | Cowrie Observable Behavior | MITRE ATT&CK Technique | Description |
| :--- | :--- | :--- | :--- |
| `Scanner` | TCP/SSH handshake completed with zero login attempts | **T1595** — *Active Scanning* | Automated internet-wide port/banner probers (e.g., ZGrab, Nmap, Masscan) |
| `Automated_BruteForce` | Rapid failed credential attempts (`cowrie.login.failed`) | **T1110** — *Brute Force* | Dictionary/credential-stuffing bots (e.g., Paramiko, libssh2) |
| `Interactive_Exploiter` | Successful login (`cowrie.login.success`) + shell commands (`cowrie.command.input`) | **T1059** — *Command and Scripting Interpreter* | Post-compromise payload droppers, enumeration, and persistence scripts |

---

## Local Offline Analysis & ML Pipeline

Create a Python virtual environment and install dependencies:
```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# Linux/macOS:        source .venv/bin/activate
pip install -r requirements.txt
```

Run the end-to-end pipeline on the included synthetic `sample_data/` (or your captured `raw_data/`):
```bash
python pipeline/correlate_logs.py --cowrie sample_data/mock_cowrie.json --zeek sample_data/mock_conn.log --output output/labeled_flows.csv
python pipeline/train_classifier.py --input output/labeled_flows.csv --metrics output/model_metrics.txt
python pipeline/generate_charts.py --flows output/labeled_flows.csv --out-dir output/charts
```

Generated outputs:
- `output/labeled_flows.csv` — Anonymized, labeled encrypted flow dataset
- `output/model_metrics.txt` — Precision, recall, F1-score, confusion matrix, and feature importance rankings
- `output/charts/` — 300 DPI PNG figures (`traffic_clusters.png`, `top_hassh_fingerprints.png`, `confusion_matrix.png`, `feature_importance.png`)

---

## Live Attack Telemetry Dashboard

`pipeline/live_dashboard.py` provides an auto-refreshing (3s) dark-mode web dashboard displaying live attack counts, MITRE ATT&CK mappings, top HASSH client fingerprints, and recent correlated flows.

> **1 GB EC2 Resource Note:** Keep the EC2 instance strictly as a lightweight capture sensor (Cowrie + Zeek only). Do **not** run `live_dashboard.py` directly on a 1 GB RAM `t2.micro`/`t3.micro` host, as loading `pandas` and re-parsing growing logs can trigger OOM. Instead, sync logs to your local workstation and run the dashboard locally.

### Local Demo Mode (Synthetic Data)
```bash
python pipeline/live_dashboard.py --cowrie sample_data/mock_cowrie.json --zeek sample_data/mock_conn.log
```
Open `http://127.0.0.1:8501` in your browser.

### Live EC2 Monitoring (Zero Load on EC2)
1. **Terminal 1 — Periodically sync logs from EC2 to `./raw_data/`** over hardened SSH port `22222`:
   - **Windows PowerShell:**
     ```powershell
     mkdir raw_data -Force | Out-Null
     while ($true) {
       scp -i C:\path\to\key.pem -P 22222 `
         ubuntu@<EC2_PUBLIC_IP>:/home/cowrie/cowrie/var/log/cowrie/cowrie.json `
         ubuntu@<EC2_PUBLIC_IP>:/opt/zeek/logs/current/conn.log `
         ubuntu@<EC2_PUBLIC_IP>:/opt/zeek/logs/current/ssh.log `
         .\raw_data\
       Start-Sleep -Seconds 15
     }
     ```
   - **Linux / macOS / Git Bash:**
     ```bash
     mkdir -p raw_data
     while true; do
       scp -i /path/to/key.pem -P 22222 \
         ubuntu@<EC2_PUBLIC_IP>:/home/cowrie/cowrie/var/log/cowrie/cowrie.json \
         ubuntu@<EC2_PUBLIC_IP>:/opt/zeek/logs/current/conn.log \
         ubuntu@<EC2_PUBLIC_IP>:/opt/zeek/logs/current/ssh.log \
         ./raw_data/
       sleep 15
     done
     ```
2. **Terminal 2 — Run the dashboard locally** using your workstation's RAM/CPU:
   ```bash
   python pipeline/live_dashboard.py --cowrie raw_data/cowrie.json --zeek raw_data/conn.log
   ```
3. Open `http://127.0.0.1:8501` on your local workstation to watch live attacks arrive in real time.

---

## Testing & Verification

```bash
bash -n deploy/setup_aws_ndr.sh
python -m unittest discover -s tests -v
```

---

## License

This project is licensed under the MIT License — see [LICENSE](LICENSE) for details.

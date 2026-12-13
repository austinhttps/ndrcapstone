# NDR Capstone — Operations & Telemetry Guide

Practical runbook for connecting to the AWS EC2 sensor node, pulling full or incremental Cowrie + Zeek logs to your workstation, hosting the live web dashboard locally, and running the offline ML/charting pipeline.

---

## 1. Prerequisites

- **Local repository & Python environment**
  ```bash
  git clone https://github.com/austinhttps/ndrcapstone.git
  cd ndrcapstone
  python -m venv .venv
  ```
  Activate the virtual environment and install dependencies:
  - **Windows (PowerShell):**
    ```powershell
    .venv\Scripts\Activate.ps1
    pip install -r requirements.txt
    ```
  - **Linux / macOS / Git Bash:**
    ```bash
    source .venv/bin/activate
    pip install -r requirements.txt
    ```
- **EC2 SSH key (`.pem`)** with restricted permissions:
  - **Linux / macOS:** `chmod 400 /path/to/key.pem`
  - **Windows PowerShell:** ensure only your user has read access (if `ssh` complains about permissions, remove inherited permissions via File Properties → Security → Advanced, or `icacls C:\path\to\key.pem /inheritance:r /grant:r "$($env:USERNAME):(R)"`).
- **AWS Security Group:** Inbound TCP `22222` must allow `<YOUR_CURRENT_PUBLIC_IP>/32` (and TCP `22` open `0.0.0.0/0` for the Cowrie honeypot).

---

## 2. Sign Into the Server

`deploy/setup_aws_ndr.sh` moves administrative SSH from port `22` to **port `22222`** (port `22` is redirected to Cowrie on `2222`).

### Direct SSH
```bash
ssh -i /path/to/key.pem -p 22222 ubuntu@<EC2_PUBLIC_IP>
```

### Optional: SSH Config Alias
Add this to `~/.ssh/config` (on Windows: `C:\Users\<YOU>\.ssh\config`) so you can connect with `ssh ndr-sensor`:

```sshconfig
Host ndr-sensor
    HostName <EC2_PUBLIC_IP>
    User ubuntu
    Port 22222
    IdentityFile /path/to/key.pem
    ServerAliveInterval 60
```

### Quick Health Checks on the EC2 Host
Once signed in, verify both sensors and host resources:
```bash
# Check Zeek status
sudo /opt/zeek/bin/zeekctl status

# Check Cowrie service or container
sudo systemctl status cowrie --no-pager || docker ps

# Check memory + 2 GB swap safety net & disk space
free -h
df -h

# Check UFW firewall rules
sudo ufw status verbose
```

---

## 3. Fetch Full Log History

### Where Logs Live on the EC2 Host
| Sensor | Live Log Path | Rotated / Archived Logs |
| :--- | :--- | :--- |
| **Cowrie** | `/home/cowrie/cowrie/var/log/cowrie/cowrie.json` | `/home/cowrie/cowrie/var/log/cowrie/cowrie.json.*` (if rotated) |
| **Zeek (`conn` & `ssh`)** | `/opt/zeek/logs/current/conn.log`<br>`/opt/zeek/logs/current/ssh.log` | `/opt/zeek/logs/YYYY-MM-DD/conn.*.log.gz`<br>`/opt/zeek/logs/YYYY-MM-DD/ssh.*.log.gz` |

### Download All Historical + Current Logs
Both `pipeline/correlate_logs.py` and `pipeline/live_dashboard.py` accept a **directory** for `--zeek` (for example `--zeek raw_data`), recursively finding `conn.log`, `conn.*.log`, `conn.*.log.gz`, `ssh.log`, `ssh.*.log`, and `ssh.*.log.gz`, and deduplicating records by Zeek `uid`.

- **Windows PowerShell:**
  ```powershell
  mkdir raw_data\zeek_archive -Force | Out-Null

  # 1. Pull Cowrie log(s)
  scp -i C:\path\to\key.pem -P 22222 `
    ubuntu@<EC2_PUBLIC_IP>:/home/cowrie/cowrie/var/log/cowrie/cowrie.json* `
    .\raw_data\

  # 2. Pull all Zeek archived date folders + current/
  scp -i C:\path\to\key.pem -P 22222 -r `
    ubuntu@<EC2_PUBLIC_IP>:/opt/zeek/logs/* `
    .\raw_data\zeek_archive\
  ```

- **Linux / macOS / Git Bash:**
  ```bash
  mkdir -p raw_data/zeek_archive

  # 1. Pull Cowrie log(s)
  scp -i /path/to/key.pem -P 22222 \
    "ubuntu@<EC2_PUBLIC_IP>:/home/cowrie/cowrie/var/log/cowrie/cowrie.json*" \
    ./raw_data/

  # 2. Pull all Zeek archived date folders + current/ (rsync skips unchanged files)
  rsync -avz -e "ssh -i /path/to/key.pem -p 22222" \
    ubuntu@<EC2_PUBLIC_IP>:/opt/zeek/logs/ \
    ./raw_data/zeek_archive/
  ```

> **If Cowrie rotated into `cowrie.json.1`, `cowrie.json.2.gz`, etc.:** `correlate_logs.py` and `live_dashboard.py` take a single file path for `--cowrie`. Combine rotated files locally into one `raw_data/cowrie_all.json` before running:
> - **Linux / macOS / Git Bash:** `zcat -f raw_data/cowrie.json* > raw_data/cowrie_all.json`
> - **Windows PowerShell (uncompressed `cowrie.json*`):** `Get-Content .\raw_data\cowrie.json* | Set-Content .\raw_data\cowrie_all.json`

---

## 4. Fetch Updated Logs into Local Machine

Keep the EC2 instance strictly as a lightweight capture node (Cowrie + Zeek only) and sync the active logs to `./raw_data/`.

### One-Time Incremental Pull
- **Windows PowerShell:**
  ```powershell
  mkdir raw_data -Force | Out-Null
  scp -i C:\path\to\key.pem -P 22222 `
    ubuntu@<EC2_PUBLIC_IP>:/home/cowrie/cowrie/var/log/cowrie/cowrie.json `
    ubuntu@<EC2_PUBLIC_IP>:/opt/zeek/logs/current/conn.log `
    ubuntu@<EC2_PUBLIC_IP>:/opt/zeek/logs/current/ssh.log `
    .\raw_data\
  ```
- **Linux / macOS / Git Bash:**
  ```bash
  mkdir -p raw_data
  scp -i /path/to/key.pem -P 22222 \
    ubuntu@<EC2_PUBLIC_IP>:/home/cowrie/cowrie/var/log/cowrie/cowrie.json \
    ubuntu@<EC2_PUBLIC_IP>:/opt/zeek/logs/current/conn.log \
    ubuntu@<EC2_PUBLIC_IP>:/opt/zeek/logs/current/ssh.log \
    ./raw_data/
  ```

### Continuous Live Sync Loop (Every 15 Seconds)
Run this in **Terminal 1** while the dashboard runs in **Terminal 2**:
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

---

## 5. Host the Web Dashboard on Your Local Machine

Make sure your `.venv` is activated, then start `pipeline/live_dashboard.py` in **Terminal 2**:

### Option A: Current Live Logs Only
```bash
python pipeline/live_dashboard.py --cowrie raw_data/cowrie.json --zeek raw_data/conn.log
```

### Option B: Full History + Live Logs (Directory Mode)
Point `--zeek` at the folder containing both your archived `.log.gz` files and current `.log` files:
```bash
python pipeline/live_dashboard.py --cowrie raw_data/cowrie.json --zeek raw_data
```

### Option C: Demo Mode (Synthetic Sample Data)
```bash
python pipeline/live_dashboard.py --cowrie sample_data/mock_cowrie.json --zeek sample_data/mock_conn.log
```

### Open in Browser
Visit **`http://127.0.0.1:8501`** (auto-refreshes every 3 seconds).

### Dashboard CLI Flags
| Flag | Default | Description |
| :--- | :--- | :--- |
| `--cowrie` | `sample_data/mock_cowrie.json` | Path to Cowrie JSON log file or directory |
| `--zeek` | `sample_data/mock_conn.log` | Path to Zeek `conn.log` or a directory containing `conn.*` / `ssh.*` logs |
| `--host` | `127.0.0.1` | Bind address |
| `--port` | `8501` | HTTP port |
| `--refresh` | `3` | UI poll interval in seconds |
| `--export-json` | *(none)* | Export sanitized telemetry JSON snapshot to `PATH` and exit without starting the HTTP server |
| `--limit` | `50` | Maximum recent correlated flows in payload |
| `--no-geoip` | `false` | Skip external GeoIP lookups (uses cached entries or `"Unknown"`) |
| `--pretty` | `false` | Pretty-print `--export-json` output with 2-space indentation |

---

## 6. Offline ML & Charting Pipeline

Once you have synced logs to `raw_data/`, run the full offline analysis pipeline locally:

```bash
# 1. Correlate Cowrie ground truth with Zeek metadata & anonymize IPs (SHA-256)
python pipeline/correlate_logs.py --cowrie raw_data/cowrie.json --zeek raw_data --output output/labeled_flows.csv

# 2. Train Random Forest classifier on encrypted metadata features only
python pipeline/train_classifier.py --input output/labeled_flows.csv --metrics output/model_metrics.txt

# 3. Generate 300 DPI publication-ready figures in output/charts/
python pipeline/generate_charts.py --flows output/labeled_flows.csv --out-dir output/charts
```

- **GeoIP Enrichment:** `correlate_logs.py` resolves country, city, and ASN before hashing IPs and caches results by SHA-256 hash in `output/geoip_cache.json`. Pass `--no-geoip` to skip network lookups when running offline.
- **Correlation Window:** Defaults to `--window 5.0` (±5 seconds between Cowrie session timestamp and Zeek `conn.log` flow).

---

## 7. Operational Best Practices & Troubleshooting

- **Do not run the web server or ML training on a 1 GB EC2 instance:** `t2.micro` / `t3.micro` hosts can OOM-kill Zeek or Cowrie when loading `pandas` (`live_dashboard.py`, `correlate_logs.py`, `train_classifier.py`). Pull logs and run `pipeline/` scripts locally. *(For 24/7 public updates on `ndr.austinmirando.com` without running `pandas` on EC2, use the stdlib-only `deploy/ec2_export_r2.py` + `deploy/install_ec2_r2_timer.sh` documented in [docs/CLOUDFLARE_DEPLOYMENT.md](docs/CLOUDFLARE_DEPLOYMENT.md).)*
- **Keep secrets and raw logs out of Git:** `.gitignore` already excludes `raw_data/`, `output/`, `*.log`, `*.log.gz`, `cowrie.json*`, and `*.pem`. Always run `git status` before committing.
- **SSH `Connection timed out` on port `22222`:** Your public IP may have changed. Update the AWS Security Group inbound rule for TCP `22222` to your new `<YOUR_PUBLIC_IP>/32`.
- **Dashboard shows `0` correlated flows:**
  1. Confirm `raw_data/cowrie.json` and `raw_data/conn.log` are non-empty and cover the same time window.
  2. Confirm Zeek is running on EC2 (`sudo /opt/zeek/bin/zeekctl status`) and capturing on the primary interface.
  3. Verify `ssh.log` is in the same directory as `conn.log` (or inside `--zeek raw_data`) so HASSH fingerprints populate.
- **Run unit tests locally** after any pipeline edits:
  ```bash
  python -m unittest discover -s tests -v
  ```

---

## 8. Public Static Hosting (Cloudflare Pages & Cloudflare R2)

To publish the dashboard publicly (for example at `https://ndr.austinmirando.com`) without exposing your workstation or overloading the 1 GB EC2 sensor node, export sanitized JSON snapshots locally and upload them to Cloudflare R2 while hosting `web/` on Cloudflare Pages.

1. **Apply R2 CORS policy** (one-time setup):
   ```bash
   npx wrangler r2 bucket create ndr-telemetry
   npx wrangler r2 bucket cors set ndr-telemetry --file deploy/r2_cors.json
   ```
2. **Deploy static assets (`web/`) to Cloudflare Pages:**
   ```bash
   bash deploy/publish_pages.sh --dry-run
   bash deploy/publish_pages.sh
   ```
   *(Pass `TELEMETRY_URL="https://telemetry.ndr.austinmirando.com/live.json"` to override the endpoint in a temporary staging copy without modifying tracked `web/config.json`.)*
3. **Export and push a sanitized telemetry snapshot to R2 (`--remote`):**
   - **Bash (Linux / macOS / Git Bash):**
     ```bash
     bash deploy/push_telemetry_r2.sh --dry-run
     R2_BUCKET=ndr-telemetry bash deploy/push_telemetry_r2.sh
     ```
   - **Windows PowerShell:**
     ```powershell
     .\deploy\push_telemetry_r2.ps1 -DryRun
     .\deploy\push_telemetry_r2.ps1 -R2Bucket ndr-telemetry
     ```

See [`docs/CLOUDFLARE_DEPLOYMENT.md`](docs/CLOUDFLARE_DEPLOYMENT.md) for custom domain setup (`telemetry.ndr.austinmirando.com` and `ndr.austinmirando.com`), `cron` / Windows Task Scheduler automation, and verification commands.

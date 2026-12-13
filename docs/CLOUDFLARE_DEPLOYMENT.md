# Cloudflare Pages & R2 Deployment Guide

Deploy the NDR live attack telemetry dashboard as a zero-build static web app on **Cloudflare Pages** (`https://ndr.austinmirando.com`) backed by sanitized JSON snapshots stored in **Cloudflare R2** (`https://telemetry.ndr.austinmirando.com/live.json`).

---

## Architecture & Security Model

Two publishing modes are supported, both feeding the same static **Cloudflare Pages** frontend (`https://ndr.austinmirando.com`) from **Cloudflare R2** (`https://telemetry.ndr.austinmirando.com/live.json`):

```text
Mode A — 24/7 EC2 Auto-Push (Recommended for Always-On Updates):
EC2 Sensor (1 GB RAM) ──ec2_export_r2.py (stdlib only, <25 MB RAM)──HTTPS PUT (SigV4, port 443)──▶ Cloudflare R2
  Cowrie + Zeek + systemd timer (every 5 min)                                                       telemetry.ndr.austinmirando.com/live.json
                                                                                                         ▲
Mode B — Workstation Pull + Wrangler Push:                                                               │ HTTPS fetch (CORS)
EC2 Sensor ──scp/rsync (port 22222)──▶ Workstation (Python + Pandas) ──wrangler r2 (--remote)────────────┘
                                                                                                 Cloudflare Pages (web/)
                                                                                                 ndr.austinmirando.com
```

- **Safe for 1 GB RAM EC2:** `deploy/ec2_export_r2.py` uses **only Python's standard library** (zero `pandas`, zero `boto3`, zero Node/Wrangler), opens Cowrie/Zeek logs strictly read-only, and stays under ~25 MB RAM. Heavy ML/charting (`pipeline/train_classifier.py`, `pipeline/generate_charts.py`) still runs only on your workstation.
- **Public privacy by design:**
  - Attacker IPs are SHA-256 hashed (`src_ip_hash_short`).
  - Decrypted credentials, usernames, passwords, and shell commands are never included.
  - `source_info` is sanitized (`sensor_status`, `mode`, `cowrie_active`, `zeek_active`, `updated_utc`, `last_flow_utc`) with zero raw filesystem paths.
- **Zero hardcoded secrets & strict isolation:** All deployment scripts (`deploy/ec2_export_r2.py`, `deploy/install_ec2_r2_timer.sh`, `deploy/publish_pages.sh`, `deploy/push_telemetry_r2.sh`, `deploy/push_telemetry_r2.ps1`) read credentials from environment variables or a `chmod 600` file owned by `ubuntu` (unreadable by the `cowrie` honeypot user).

---

## Prerequisites

1. **Cloudflare Account & Domain:** `austinmirando.com` managed on Cloudflare DNS with **R2** and **Pages** enabled.
2. **Node.js & Wrangler (v3 or v4):**
   ```bash
   npx wrangler --version
   ```
   Authenticate interactively on your workstation:
   ```bash
   npx wrangler login
   ```
   Or for headless/scheduled runs, export scoped Cloudflare credentials in your shell/task environment (never commit to Git):
   - `CLOUDFLARE_API_TOKEN` (scoped to **Workers R2 Storage: Edit** and/or **Cloudflare Pages: Edit**)
   - `CLOUDFLARE_ACCOUNT_ID`
3. **Local Python Environment:** `.venv` created with `pip install -r requirements.txt`.

---

## 1. Create the R2 Bucket, Apply CORS & Bind Custom Domain

1. **Create the bucket:**
   ```bash
   npx wrangler r2 bucket create ndr-telemetry
   ```

2. **Apply the CORS policy (`deploy/r2_cors.json`):**
   This permits read-only `GET`/`HEAD` requests from `https://ndr.austinmirando.com` and local preview origins (`127.0.0.1` / `localhost` on ports `8501` and `8000`).
   ```bash
   npx wrangler r2 bucket cors set ndr-telemetry --file deploy/r2_cors.json
   npx wrangler r2 bucket cors list ndr-telemetry
   ```

3. **Attach the custom domain:**
   In the Cloudflare Dashboard:
   1. Open **R2 Object Storage** → `ndr-telemetry` → **Settings**.
   2. Under **Public Access → Custom Domains**, click **Connect Domain**.
   3. Enter `telemetry.ndr.austinmirando.com` and confirm the DNS record creation.

   *(Alternative for quick testing without a custom domain: enable the managed `r2.dev` public URL in R2 Settings and override `TELEMETRY_URL` during Pages deployment.)*

---

## 2. Configure & Deploy Static Frontend to Cloudflare Pages

The static dashboard lives in `web/`:
- `web/index.html`, `web/styles.css`, `web/app.js` — pure HTML/CSS/JS bento dashboard (zero build step).
- `web/config.json` — default endpoint configuration:
  ```json
  {
    "telemetryUrl": "https://telemetry.ndr.austinmirando.com/live.json",
    "refreshSeconds": 60,
    "mode": "static"
  }
  ```
- `web/_headers` — enforces `Cache-Control: no-store` on `/config.json` and baseline security headers (`X-Content-Type-Options`, `Referrer-Policy`, `Content-Security-Policy` permitting `connect-src 'self' https:`).

### First-Time Pages Project Creation
```bash
npx wrangler pages project create ndr-capstone --production-branch main
```

### Dry-Run Validation (No Network Calls)
```bash
bash deploy/publish_pages.sh --dry-run
```

### Deploy to Cloudflare Pages
- **Using the default `web/config.json`:**
  ```bash
  bash deploy/publish_pages.sh
  ```
- **Overriding the telemetry endpoint without modifying tracked `web/config.json`:**
  `publish_pages.sh` copies `web/.` (including `_headers`) to a temporary staging directory, rewrites only the staged `config.json` via Python, deploys, and deletes the temporary directory on exit:
  ```bash
  TELEMETRY_URL="https://telemetry.ndr.austinmirando.com/live.json" \
    CF_PAGES_PROJECT="ndr-capstone" \
    bash deploy/publish_pages.sh
  ```

### Bind `ndr.austinmirando.com`
1. In Cloudflare Dashboard, open **Workers & Pages** → `ndr-capstone` → **Custom domains**.
2. Click **Set up a custom domain**, enter `ndr.austinmirando.com`, and activate DNS.

### Local Static Preview (Without `live_dashboard.py`)
```bash
python -m http.server 8000 -d web
```
You can also point any static instance at a custom JSON snapshot via query parameter, e.g. `http://127.0.0.1:8000/?source=/live_snapshot.json`.

---

## 3. Export & Push Telemetry Snapshots to R2

`deploy/push_telemetry_r2.sh` (Bash) and `deploy/push_telemetry_r2.ps1` (Windows PowerShell) perform three steps:
1. Run `pipeline/live_dashboard.py --export-json output/live_snapshot.json`.
2. Validate the generated JSON and verify that zero raw filesystem paths leak into the payload.
3. Upload to R2 with `--remote` (required by Wrangler v3/v4 so objects go to remote R2 instead of local Miniflare storage) and `Cache-Control: public, max-age=30`.

### Dry-Run Validation (Offline Safe)
When `raw_data/` is absent, `--dry-run` / `-DryRun` automatically falls back to `sample_data/` and skips external GeoIP lookups (`--no-geoip`):

- **Bash (Linux / macOS / Git Bash):**
  ```bash
  bash deploy/push_telemetry_r2.sh --dry-run
  ```
- **Windows PowerShell:**
  ```powershell
  .\deploy\push_telemetry_r2.ps1 -DryRun
  ```

### One-Time Live Upload
- **Bash:**
  ```bash
  R2_BUCKET=ndr-telemetry bash deploy/push_telemetry_r2.sh
  ```
  *(Pass `--no-geoip` to skip external `ip-api.com` queries and use only cached GeoIP entries.)*
- **Windows PowerShell:**
  ```powershell
  .\deploy\push_telemetry_r2.ps1 -R2Bucket ndr-telemetry
  ```

### Script Parameters & Environment Variables

| Env Var | CLI Flag (Bash / PowerShell) | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `R2_BUCKET` | `--bucket` / `-R2Bucket` | *(required for live upload)* | Target R2 bucket name |
| `R2_OBJECT_KEY` | `--key` / `-R2ObjectKey` | `live.json` | Object key inside the bucket |
| `COWRIE_PATH` | `--cowrie` / `-CowriePath` | `raw_data/cowrie` or `raw_data/cowrie.json` (`sample_data/mock_cowrie.json` in dry-run) | Cowrie JSON log path |
| `ZEEK_PATH` | `--zeek` / `-ZeekPath` | `raw_data/zeek` or `raw_data` (`sample_data/mock_conn.log` in dry-run) | Zeek log file or directory |
| `SNAPSHOT_PATH` | `--snapshot` / `-SnapshotPath` | `output/live_snapshot.json` | Local exported JSON path |
| `R2_CACHE_CONTROL` | `--cache-control` / `-R2CacheControl` | `public, max-age=30` | HTTP `Cache-Control` metadata |
| `NO_GEOIP=1` | `--no-geoip` / `-NoGeoip` | On in `--dry-run` | Skip external GeoIP lookups |
| `DRY_RUN=1` | `--dry-run` / `-DryRun` | Off | Export & validate locally without uploading |

---

## 4. 24/7 EC2 Auto-Push to R2 (Recommended for Always-On Updates)

Use `deploy/ec2_export_r2.py` + `deploy/install_ec2_r2_timer.sh` to push `live.json` directly from the EC2 sensor over outbound HTTPS (port `443`, already permitted by UFW) every 5 minutes — even when your local PC is off.

### Step 1: Create a Least-Privilege R2 API Token
1. In the Cloudflare Dashboard, open **R2 Object Storage** → **Manage R2 API Tokens** → **Create API token**.
2. Set **Permissions** to **Object Read & Write**.
3. Under **Specify bucket(s)**, select **Apply to specific buckets only** → `ndr-telemetry`.
4. Create the token and note the **Access Key ID**, **Secret Access Key**, and your **Account ID** (found in the R2 overview URL/sidebar).

### Step 2: Copy Exporter Scripts to EC2 (SSH Port `22222`)
```bash
scp -i /path/to/key.pem -P 22222 \
  deploy/ec2_export_r2.py \
  deploy/install_ec2_r2_timer.sh \
  ubuntu@<EC2_PUBLIC_IP>:~/
```

### Step 3: Install the `systemd` Timer on EC2
Sign into EC2 (`ssh -i /path/to/key.pem -p 22222 ubuntu@<EC2_PUBLIC_IP>`) and run the idempotent installer:
```bash
sudo bash ~/install_ec2_r2_timer.sh --interval 5
```
*(Pass `--no-geoip` if you want to disable external `ip-api.com` lookups on EC2; UFW already allows outbound port `80`/`443` if you keep GeoIP enabled.)*

### Step 4: Populate Credentials & Test
1. Open `/etc/ndr-exporter/r2.env` (created with `chmod 600` and owned by `ubuntu:ubuntu`, unreadable by `cowrie`):
   ```bash
   sudoedit /etc/ndr-exporter/r2.env
   ```
   Fill in:
   ```dotenv
   R2_ACCOUNT_ID=<your-cloudflare-account-id>
   R2_ACCESS_KEY_ID=<your-r2-access-key-id>
   R2_SECRET_ACCESS_KEY=<your-r2-secret-access-key>
   R2_BUCKET=ndr-telemetry
   R2_OBJECT_KEY=live.json
   R2_CACHE_CONTROL=public, max-age=30
   ```
2. Run an offline dry-run check first:
   ```bash
   sudo -u ubuntu bash -c 'set -a && source /etc/ndr-exporter/r2.env && python3 /opt/ndr-exporter/ec2_export_r2.py --dry-run'
   ```
3. Trigger an immediate live upload and inspect logs:
   ```bash
   sudo systemctl start ndr-r2-exporter.service
   systemctl list-timers ndr-r2-exporter.timer --no-pager
   journalctl -u ndr-r2-exporter.service -n 20 --no-pager
   ```

### Pausing, Disabling, or Tearing Down
- **Temporarily pause auto-push:**
  ```bash
  sudo systemctl stop ndr-r2-exporter.timer
  ```
- **Resume auto-push:**
  ```bash
  sudo systemctl start ndr-r2-exporter.timer
  ```
- **Uninstall systemd units before tearing down EC2:**
  ```bash
  sudo bash ~/install_ec2_r2_timer.sh --uninstall
  sudo rm -rf /etc/ndr-exporter /opt/ndr-exporter /var/cache/ndr-exporter
  ```
  Also revoke the R2 API token in Cloudflare Dashboard (**R2 Object Storage → Manage R2 API Tokens**) when decommissioning the sensor.

---

## 5. Alternative: Scheduled Workstation Sync + Upload

If you prefer keeping the EC2 node completely free of R2 credentials, run log collection and R2 publishing on a schedule from your workstation instead.

### Option A: Linux / macOS `cron`
Create a small local wrapper script outside the repo (for example `~/bin/sync_ndr_r2.sh`) that loads your local `CLOUDFLARE_API_TOKEN` / `CLOUDFLARE_ACCOUNT_ID` from a `0600` file, syncs logs over SSH port `22222`, and pushes to R2:

```bash
#!/usr/bin/env bash
set -euo pipefail

# Store tokens outside the Git repository with chmod 600
source "$HOME/.config/ndr/cloudflare.env"

REPO_DIR="$HOME/ndrcapstone"
KEY_PATH="$HOME/.ssh/ndr-sensor.pem"
EC2_HOST="ubuntu@<EC2_PUBLIC_IP>"

mkdir -p "$REPO_DIR/raw_data"
scp -i "$KEY_PATH" -P 22222 \
  "$EC2_HOST:/home/cowrie/cowrie/var/log/cowrie/cowrie.json" \
  "$EC2_HOST:/opt/zeek/logs/current/conn.log" \
  "$EC2_HOST:/opt/zeek/logs/current/ssh.log" \
  "$REPO_DIR/raw_data/"

R2_BUCKET=ndr-telemetry bash "$REPO_DIR/deploy/push_telemetry_r2.sh" --no-geoip
```

Schedule every 2 minutes with `flock` (`crontab -e`):
```cron
*/2 * * * * flock -n /tmp/ndr_r2_sync.lock "$HOME/bin/sync_ndr_r2.sh" >> "$HOME/ndr_r2_sync.log" 2>&1
```

### Option B: Windows Task Scheduler
Create a local PowerShell wrapper outside the Git repo (for example `C:\Scripts\Sync-NdrR2.ps1`):

```powershell
$ErrorActionPreference = "Stop"
$RepoDir = "C:\Users\Austi\Dev\ndrcapstone"
$KeyPath = "C:\Users\Austi\.ssh\ndr-sensor.pem"
$Ec2Host = "ubuntu@<EC2_PUBLIC_IP>"

mkdir "$RepoDir\raw_data" -Force | Out-Null
scp -i $KeyPath -P 22222 `
  "${Ec2Host}:/home/cowrie/cowrie/var/log/cowrie/cowrie.json" `
  "${Ec2Host}:/opt/zeek/logs/current/conn.log" `
  "${Ec2Host}:/opt/zeek/logs/current/ssh.log" `
  "$RepoDir\raw_data\"

& "$RepoDir\deploy\push_telemetry_r2.ps1" -R2Bucket "ndr-telemetry" -NoGeoip
```

Register a scheduled task (runs every 2 minutes under your user account, assuming `npx wrangler login` or user environment variables `CLOUDFLARE_API_TOKEN` / `CLOUDFLARE_ACCOUNT_ID` are configured):
1. Open **Task Scheduler** → **Create Task**.
2. **Triggers:** On a schedule → Repeat task every **5 minutes** (or **2 minutes**) indefinitely.
3. **Actions:** Start a program → `powershell.exe` with arguments:
   `-NoProfile -ExecutionPolicy Bypass -File "C:\Scripts\Sync-NdrR2.ps1"`
4. **Settings:** Select *Do not start a new instance* if the task is already running.

---

## 6. Post-Deployment Verification

1. **Verify Pages `config.json` cache headers:**
   ```bash
   curl -I https://ndr.austinmirando.com/config.json
   ```
   Confirm `Cache-Control: no-store`.
2. **Verify R2 telemetry endpoint & CORS headers:**
   ```bash
   curl -I -H "Origin: https://ndr.austinmirando.com" https://telemetry.ndr.austinmirando.com/live.json
   ```
   Confirm `HTTP/2 200`, `Content-Type: application/json`, and `Access-Control-Allow-Origin: https://ndr.austinmirando.com`.
3. **Verify privacy sanitization:**
   Confirm `source_info` in `https://telemetry.ndr.austinmirando.com/live.json` has no `cowrie` or `zeek` path keys and `recent_flows` contains only SHA-256 `src_ip_hash_short` values and metadata.

<#
.SYNOPSIS
    Export a sanitized NDR telemetry JSON snapshot and upload it to Cloudflare R2.

.DESCRIPTION
    Invokes pipeline/live_dashboard.py --export-json, verifies the output JSON
    contains no raw filesystem paths, and uploads to Cloudflare R2 using
    `npx wrangler r2 object put ... --remote`.
#>

[CmdletBinding()]
param(
    [string]$R2Bucket = $env:R2_BUCKET,
    [string]$R2ObjectKey = $(if ($env:R2_OBJECT_KEY) { $env:R2_OBJECT_KEY } else { "live.json" }),
    [string]$CowriePath = $env:COWRIE_PATH,
    [string]$ZeekPath = $env:ZEEK_PATH,
    [string]$SnapshotPath = $(if ($env:SNAPSHOT_PATH) { $env:SNAPSHOT_PATH } else { "output/live_snapshot.json" }),
    [string]$R2CacheControl = $(if ($env:R2_CACHE_CONTROL) { $env:R2_CACHE_CONTROL } else { "public, max-age=30" }),
    [string]$PythonBin = $env:PYTHON_BIN,
    [int]$Limit = 0,
    [switch]$Pretty,
    [switch]$NoGeoip,
    [switch]$Geoip,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

$IsDryRun = $DryRun.IsPresent -or ($env:DRY_RUN -eq "1")
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

function Resolve-PythonBin {
    param([string]$Explicit, [string]$Root)
    if ($Explicit) { return $Explicit }
    $VenvWin = Join-Path $Root ".venv\Scripts\python.exe"
    if (Test-Path $VenvWin) { return $VenvWin }
    $VenvNix = Join-Path $Root ".venv\bin\python"
    if (Test-Path $VenvNix) { return $VenvNix }
    $Cmd = Get-Command python -ErrorAction SilentlyContinue
    if ($Cmd) { return $Cmd.Source }
    $Cmd3 = Get-Command python3 -ErrorAction SilentlyContinue
    if ($Cmd3) { return $Cmd3.Source }
    throw "No Python interpreter found. Set -PythonBin or PYTHON_BIN, or create .venv."
}

$PythonExe = Resolve-PythonBin -Explicit $PythonBin -Root $RepoRoot

Push-Location $RepoRoot
try {
    if (-not $CowriePath) {
        if (Test-Path "raw_data/cowrie") {
            $CowriePath = "raw_data/cowrie"
        } elseif (Test-Path "raw_data/cowrie.json" -PathType Leaf) {
            $CowriePath = "raw_data/cowrie.json"
        } elseif ($IsDryRun) {
            $CowriePath = "sample_data/mock_cowrie.json"
        } else {
            throw "No Cowrie logs found at raw_data/cowrie or raw_data/cowrie.json. Pass -CowriePath or set COWRIE_PATH."
        }
    }

    if (-not $ZeekPath) {
        if (Test-Path "raw_data/zeek") {
            $ZeekPath = "raw_data/zeek"
        } elseif ((Test-Path "raw_data" -PathType Container) -and ((Test-Path "raw_data/conn.log" -PathType Leaf) -or (Get-ChildItem "raw_data" -Filter "conn.*.log*" -File -ErrorAction SilentlyContinue))) {
            $ZeekPath = "raw_data"
        } elseif ($IsDryRun) {
            $ZeekPath = "sample_data/mock_conn.log"
        } else {
            throw "No Zeek logs found in raw_data/zeek or raw_data/. Pass -ZeekPath or set ZEEK_PATH."
        }
    }

    $UseNoGeoip = $NoGeoip.IsPresent -or ($env:NO_GEOIP -eq "1") -or ($IsDryRun -and -not $Geoip.IsPresent -and ($env:NO_GEOIP -ne "0"))
    $UsePretty = $Pretty.IsPresent -or ($env:PRETTY -eq "1")

    $ExportArgs = @(
        "pipeline/live_dashboard.py",
        "--cowrie", $CowriePath,
        "--zeek", $ZeekPath,
        "--export-json", $SnapshotPath
    )
    if ($UseNoGeoip) { $ExportArgs += "--no-geoip" }
    if ($UsePretty) { $ExportArgs += "--pretty" }
    if ($Limit -gt 0) { $ExportArgs += @("--limit", "$Limit") }

    Write-Host "Exporting telemetry snapshot to $SnapshotPath..."
    & $PythonExe @ExportArgs
    if ($LASTEXITCODE -ne 0) {
        throw "live_dashboard.py --export-json failed with exit code $LASTEXITCODE"
    }

    $VerifyCode = @'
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

print(f"Validated snapshot: total_flows={data['total_flows']} mode={source_info.get('mode', 'unknown')}")
'@
    $VerifyCode | & $PythonExe - $SnapshotPath $CowriePath $ZeekPath
    if ($LASTEXITCODE -ne 0) {
        throw "Snapshot validation failed with exit code $LASTEXITCODE"
    }

    $EffectiveBucket = $R2Bucket
    if (-not $EffectiveBucket) {
        if ($IsDryRun) {
            $EffectiveBucket = "ndr-telemetry"
        } else {
            throw "R2Bucket is required for live upload (pass -R2Bucket or set R2_BUCKET)."
        }
    }

    $WranglerArgs = @(
        "wrangler", "r2", "object", "put",
        "$EffectiveBucket/$R2ObjectKey",
        "--file", $SnapshotPath,
        "--content-type", "application/json",
        "--cache-control", $R2CacheControl,
        "--remote"
    )

    if ($IsDryRun) {
        $FormattedArgs = ($WranglerArgs | ForEach-Object {
            if ($_ -match '\s') { "`"$_`"" } else { $_ }
        }) -join " "
        Write-Host "[DRY-RUN] Command: npx $FormattedArgs"
        exit 0
    }

    if (-not (Get-Command npx -ErrorAction SilentlyContinue)) {
        throw "npx not found. Install Node.js (with Wrangler) to upload to R2."
    }

    Write-Host "Uploading $SnapshotPath to r2://$EffectiveBucket/$R2ObjectKey..."
    & npx @WranglerArgs
    if ($LASTEXITCODE -ne 0) {
        throw "wrangler r2 object put failed with exit code $LASTEXITCODE"
    }
} finally {
    Pop-Location
}

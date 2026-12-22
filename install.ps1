param(
    [switch]$InstallSensors
)
# DiodeGuard one-command installer (Windows PowerShell)
# Creates .venv (if absent), installs dependencies, detects/optionally installs
# Wireshark (dumpcap), initializes var/ folders + runtime config, and runs preflight.
$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

Write-Host "== DiodeGuard Installer ==" -ForegroundColor Cyan

$Python = Get-Command python -ErrorAction SilentlyContinue
if (-not $Python) {
    Write-Error "Python 3.10+ not found on PATH. Install Python and re-run."
    exit 1
}
Write-Host "Python: $(python --version)"

if (-not (Test-Path "$Root\.venv\Scripts\python.exe")) {
    Write-Host "Creating virtual environment (.venv)..."
    python -m venv "$Root\.venv"
}
$VenvPy = "$Root\.venv\Scripts\python.exe"
& $VenvPy -m pip install --upgrade pip -q
& $VenvPy -m pip install -r "$Root\requirements.txt" -q

foreach ($dir in @("var\spool", "var\state", "var\reports", "var\exports", "var\logs", "var\corpus")) {
    New-Item -ItemType Directory -Force -Path (Join-Path $Root $dir) | Out-Null
}

if (-not (Test-Path "$Root\var\runtime_config.json")) {
    Copy-Item "$Root\docs\runtime_config.example.json" "$Root\var\runtime_config.json"
    Write-Host "Initialized var\runtime_config.json"
}

if (-not (Test-Path "$Root\var\state\allowlist.json")) {
    '{"cidrs":[],"domains":[],"ports":[],"ja4s":[],"threat_classes":[]}' | Set-Content -Encoding UTF8 "$Root\var\state\allowlist.json"
    Write-Host "Initialized var\state\allowlist.json"
}

Write-Host "`nPassive Sensor Detection:" -ForegroundColor Cyan
$Dumpcap = & $VenvPy -c "import importlib.util; s=importlib.util.spec_from_file_location('cs','scripts/capture_spool.py'); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); print(m.find_capture_binary('dumpcap') or '')"
if ($Dumpcap) {
    Write-Host "  [OK] dumpcap: $Dumpcap" -ForegroundColor Green
} else {
    Write-Host "  [--] dumpcap (Wireshark) not found" -ForegroundColor Yellow
    $HasWinget = Get-Command winget -ErrorAction SilentlyContinue
    if ($HasWinget) {
        $DoInstall = $InstallSensors
        if (-not $DoInstall -and [Environment]::UserInteractive) {
            $Ans = Read-Host "  Install Wireshark via winget for live capture? [y/N]"
            $DoInstall = ($Ans -match "^[Yy]")
        }
        if ($DoInstall) {
            Write-Host "  Installing WiresharkFoundation.Wireshark via winget..." -ForegroundColor Cyan
            winget install --id WiresharkFoundation.Wireshark -e --accept-source-agreements --accept-package-agreements
        }
    } else {
        Write-Host "  Install Wireshark manually from https://www.wireshark.org/ for live capture." -ForegroundColor Yellow
    }
}

foreach ($tool in @("zeek", "suricata", "docker")) {
    if (Get-Command $tool -ErrorAction SilentlyContinue) {
        Write-Host "  [OK] $tool found" -ForegroundColor Green
    } else {
        Write-Host "  [--] $tool not installed (optional)" -ForegroundColor Yellow
    }
}

Write-Host "`nRunning read-only preflight..." -ForegroundColor Cyan
& $VenvPy "$Root\scripts\preflight.py" --config "$Root\var\runtime_config.json"

Write-Host "`nInstall complete. Start everything with:" -ForegroundColor Green
Write-Host "  .\start_all.bat                          # Auto-detect network + start SOC dashboard"
Write-Host "  .\dist\DiodeGuard.exe                    # Standalone launcher (auto-interface + browser)"

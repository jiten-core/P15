param(
    [switch]$InstallSensors,
    [switch]$InstallAll,
    [switch]$BuildWeb
)
# DiodeGuard one-command installer (Windows PowerShell)
# Creates .venv, installs Python dependencies, optionally installs Node.js & Wireshark
# via winget (-InstallAll), builds web/dist if needed, initializes var/ folders, and runs preflight.
$ErrorActionPreference = "Stop"

if ($InstallAll) { $InstallSensors = $true }

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

Write-Host "== DiodeGuard One-Click Installer ==" -ForegroundColor Cyan

$Python = Get-Command python -ErrorAction SilentlyContinue
if (-not $Python) {
    $HasWinget = Get-Command winget -ErrorAction SilentlyContinue
    if ($HasWinget -and $InstallAll) {
        Write-Host "Installing Python 3.12 via winget..." -ForegroundColor Cyan
        winget install --id Python.Python.3.12 -e --accept-source-agreements --accept-package-agreements
        $Python = Get-Command python -ErrorAction SilentlyContinue
    }
    if (-not $Python) {
        Write-Error "Python 3.10+ not found on PATH. Install Python (or re-run with -InstallAll if winget is available)."
        exit 1
    }
}
Write-Host "Python: $(python --version)"

if (-not (Test-Path "$Root\.venv\Scripts\python.exe")) {
    Write-Host "Creating virtual environment (.venv)..."
    python -m venv "$Root\.venv"
}
$VenvPy = "$Root\.venv\Scripts\python.exe"
& $VenvPy -m pip install --upgrade pip -q
& $VenvPy -m pip install -r "$Root\requirements.txt" -q

foreach ($dir in @("var\spool", "var\state", "var\reports", "var\exports", "var\logs", "var\corpus", "var\uploads")) {
    New-Item -ItemType Directory -Force -Path (Join-Path $Root $dir) | Out-Null
}

# Frontend (web/dist is pre-built in release zips; rebuild only if missing or -BuildWeb)
$NeedWebBuild = $BuildWeb -or (-not (Test-Path "$Root\web\dist\index.html"))
$Npm = Get-Command npm -ErrorAction SilentlyContinue
if (-not $Npm) {
    Write-Host "  [--] Node.js/npm not found (optional unless rebuilding web/ UI)" -ForegroundColor Yellow
    $HasWinget = Get-Command winget -ErrorAction SilentlyContinue
    if ($HasWinget -and ($InstallAll -or $NeedWebBuild)) {
        Write-Host "  Installing OpenJS.NodeJS.LTS via winget..." -ForegroundColor Cyan
        winget install --id OpenJS.NodeJS.LTS -e --accept-source-agreements --accept-package-agreements
        $Npm = Get-Command npm -ErrorAction SilentlyContinue
    }
} else {
    Write-Host "  [OK] Node.js: $(node --version) / npm $(npm --version)" -ForegroundColor Green
}
if ($NeedWebBuild -and $Npm -and (Test-Path "$Root\web\package.json")) {
    Write-Host "Installing frontend dependencies & building web/dist..." -ForegroundColor Cyan
    Push-Location "$Root\web"
    try {
        npm install --no-audit --no-fund
        npm run build
    } finally {
        Pop-Location
    }
} elseif (Test-Path "$Root\web\dist\index.html") {
    Write-Host "  [OK] Pre-built React SOC bundle present (web\dist\)" -ForegroundColor Green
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
Write-Host "  .\start_soc.ps1                          # Primary React + FastAPI Passive SOC (http://127.0.0.1:8000)"
Write-Host "  .\start_all.bat                          # Auto-detect network + start all local services"
Write-Host "  .\install.ps1 -InstallAll                # Also auto-install Python/Node.js/Wireshark via winget"

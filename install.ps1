param(
    [switch]$InstallSensors,
    [switch]$InstallSuricata,
    [switch]$InstallAll,
    [switch]$FullStack,
    [switch]$BuildWeb,
    [switch]$FullDev,
    [switch]$LaunchAfter
)
# DiodeGuard one-command installer (Windows PowerShell)
# Creates .venv, installs slim SOC Python deps (or full dev deps with -FullDev/-FullStack),
# auto-installs Python/Wireshark/Suricata/Node (when missing) via winget with live PATH refresh,
# initializes var/ folders, runs preflight, and optionally launches the SOC (-LaunchAfter).
$ErrorActionPreference = "Stop"

if ($FullStack) { $InstallAll = $true; $InstallSuricata = $true; $FullDev = $true }
if ($InstallAll) { $InstallSensors = $true }

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

function Refresh-EnvPath {
    $machine = [Environment]::GetEnvironmentVariable("Path", "Machine")
    $user = [Environment]::GetEnvironmentVariable("Path", "User")
    $winApps = Join-Path $env:LOCALAPPDATA "Microsoft\WindowsApps"
    $parts = @($env:Path, $machine, $user, $winApps) | Where-Object { $_ }
    $seen = @{}
    $merged = foreach ($seg in ($parts -join ";").Split(";")) {
        $trim = $seg.Trim()
        if ($trim -and -not $seen.ContainsKey($trim.ToLower())) {
            $seen[$trim.ToLower()] = $true
            $trim
        }
    }
    $env:Path = $merged -join ";"
}

function Find-Python {
    foreach ($cand in @("python", "python3", "py")) {
        $cmd = Get-Command $cand -ErrorAction SilentlyContinue
        if ($cmd) {
            try {
                $ver = & $cmd.Source -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')" 2>$null
                if ($LASTEXITCODE -eq 0 -and $ver) {
                    return $cmd.Source
                }
            } catch {}
        }
    }
    return $null
}

Write-Host "== DiodeGuard One-Click Installer ==" -ForegroundColor Cyan

$Python = Find-Python
if (-not $Python) {
    $HasWinget = Get-Command winget -ErrorAction SilentlyContinue
    if ($HasWinget -and $InstallAll) {
        Write-Host "Installing Python 3.12 via winget..." -ForegroundColor Cyan
        winget install --id Python.Python.3.12 -e --accept-source-agreements --accept-package-agreements
        Refresh-EnvPath
        $Python = Find-Python
    }
    if (-not $Python) {
        Write-Error "Python 3.10+ not found on PATH. Install Python from https://www.python.org/downloads/ (check 'Add Python to PATH') or re-run with -InstallAll."
        exit 1
    }
}
Write-Host "Python: $(& $Python --version) ($Python)" -ForegroundColor Green

if (-not (Test-Path "$Root\.venv\Scripts\python.exe")) {
    Write-Host "Creating virtual environment (.venv)..." -ForegroundColor Cyan
    & $Python -m venv "$Root\.venv"
}
$VenvPy = "$Root\.venv\Scripts\python.exe"
$ReqFile = if ($FullDev -or (-not (Test-Path "$Root\requirements-soc.txt"))) {
    "$Root\requirements.txt"
} else {
    "$Root\requirements-soc.txt"
}
Write-Host "Installing dependencies from $(Split-Path -Leaf $ReqFile)..." -ForegroundColor Cyan
& $VenvPy -m pip install --upgrade pip -q
& $VenvPy -m pip install -r $ReqFile -q

foreach ($dir in @("var\spool", "var\state", "var\reports", "var\exports", "var\logs", "var\corpus", "var\uploads")) {
    New-Item -ItemType Directory -Force -Path (Join-Path $Root $dir) | Out-Null
}

# Frontend (web/dist is pre-built in release zips; rebuild only if missing or -BuildWeb)
$NeedWebBuild = $BuildWeb -or (-not (Test-Path "$Root\web\dist\index.html"))
$Npm = Get-Command npm -ErrorAction SilentlyContinue
if ($NeedWebBuild) {
    if (-not $Npm) {
        $HasWinget = Get-Command winget -ErrorAction SilentlyContinue
        if ($HasWinget -and $InstallAll) {
            Write-Host "  Installing OpenJS.NodeJS.LTS via winget..." -ForegroundColor Cyan
            winget install --id OpenJS.NodeJS.LTS -e --accept-source-agreements --accept-package-agreements
            Refresh-EnvPath
            $Npm = Get-Command npm -ErrorAction SilentlyContinue
        }
    }
    if ($Npm -and (Test-Path "$Root\web\package.json")) {
        Write-Host "Installing frontend dependencies & building web/dist..." -ForegroundColor Cyan
        Push-Location "$Root\web"
        try {
            npm install --no-audit --no-fund
            npm run build
        } finally {
            Pop-Location
        }
    } elseif (-not (Test-Path "$Root\web\dist\index.html")) {
        Write-Host "  [!] Node.js not found and web\dist\ is missing — will fall back to Streamlit if installed." -ForegroundColor Yellow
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
    Write-Host "  [--] dumpcap (Wireshark) not found (optional — needed only for live Wi-Fi capture)" -ForegroundColor Yellow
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
            Refresh-EnvPath
        }
    } else {
        Write-Host "  Install Wireshark manually from https://www.wireshark.org/ for live capture (demo/PCAP works without it)." -ForegroundColor Yellow
    }
}

if ($InstallSuricata) {
    $SuriExe = & $VenvPy -c "import importlib.util; s=importlib.util.spec_from_file_location('cs','scripts/capture_spool.py'); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); print(m.find_suricata() or '')"
    if (-not $SuriExe -and (Get-Command winget -ErrorAction SilentlyContinue)) {
        Write-Host "  Installing OISF.Suricata via winget..." -ForegroundColor Cyan
        winget install --id OISF.Suricata -e --accept-source-agreements --accept-package-agreements
        Refresh-EnvPath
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

Write-Host "`nInstall complete." -ForegroundColor Green
if ($LaunchAfter) {
    Write-Host "Starting DiodeGuard SOC..." -ForegroundColor Cyan
    & $VenvPy "$Root\scripts\start_soc.py" --auto-interface --open-browser --port 8000 --health-port 8787
} else {
    Write-Host "Start everything with:" -ForegroundColor Green
    Write-Host "  .\DiodeGuard.exe                         # Double-click launcher (auto-bootstraps if needed)"
    Write-Host "  .\start_soc.ps1                          # Primary React + FastAPI Passive SOC (http://127.0.0.1:8000)"
    Write-Host "  .\start_all.bat                          # Auto-detect network + start all local services"
}

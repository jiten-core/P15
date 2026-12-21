param(
    [string]$LiveInterface = "",
    [int]$Port = 8000,
    [int]$HealthPort = 8787,
    [ValidateSet("react", "streamlit")][string]$Ui = "react",
    [switch]$NoWorker
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

$Python = if (Test-Path "$Root\.venv\Scripts\python.exe") { "$Root\.venv\Scripts\python.exe" } else { "python" }
$ArgsList = @("$Root\scripts\start_soc.py", "--ui", $Ui, "--port", "$Port", "--health-port", "$HealthPort", "--open-browser")
if ($LiveInterface) { $ArgsList += @("--live-interface", $LiveInterface) } else { $ArgsList += "--auto-interface" }
if ($NoWorker) { $ArgsList += "--no-worker" }

& $Python @ArgsList

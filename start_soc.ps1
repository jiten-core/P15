param(
    [string]$LiveInterface = "",
    [int]$Port = 8501,
    [int]$HealthPort = 8787,
    [switch]$NoWorker
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

$Python = if (Test-Path "$Root\.venv\Scripts\python.exe") { "$Root\.venv\Scripts\python.exe" } else { "python" }
$ArgsList = @("$Root\scripts\start_soc.py", "--port", "$Port", "--health-port", "$HealthPort")
if ($LiveInterface) { $ArgsList += @("--live-interface", $LiveInterface) }
if ($NoWorker) { $ArgsList += "--no-worker" }

& $Python @ArgsList

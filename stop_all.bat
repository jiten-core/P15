@echo off
title Stop DiodeGuard SOC Stack
echo Stopping DiodeGuard background processes (dumpcap, worker, health, streamlit)...
powershell -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'capture_spool\.py|run_worker\.py|health_server\.py|start_soc\.py|dashboard[\\/]app\.py' } | ForEach-Object { Write-Host ('Stopping PID ' + $_.ProcessId); Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
echo Done.
pause

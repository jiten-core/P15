@echo off
title DiodeGuard Passive SOC Launcher
cd /d "%~dp0"
echo ==================================================
echo  DiodeGuard — One-Click Passive SOC Stack
echo  Auto-detects Wi-Fi/Ethernet + Spool Worker + Health + UI
echo  Read-only / No decryption / No return path
echo ==================================================
if exist ".venv\Scripts\python.exe" (
    set "PY=.venv\Scripts\python.exe"
) else (
    set "PY=python"
)
"%PY%" scripts\start_soc.py --auto-interface --open-browser --port 8000 --health-port 8787
pause

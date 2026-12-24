@echo off
title DiodeGuard Passive SOC Launcher
cd /d "%~dp0"
echo ==================================================
echo  DiodeGuard - One-Click Passive SOC Stack
echo  Auto-detects Wi-Fi/Ethernet + Spool Worker + Health + UI
echo  Read-only / No decryption / No return path
echo ==================================================
if exist ".venv\Scripts\python.exe" (
    set "PY=.venv\Scripts\python.exe"
) else (
    where python >nul 2>nul
    if errorlevel 1 (
        echo [!] Python not found. Running setup_and_run.bat...
        call "%~dp0setup_and_run.bat"
        exit /b %errorlevel%
    )
    set "PY=python"
)
"%PY%" -c "import fastapi, uvicorn, pydantic" >nul 2>nul
if errorlevel 1 (
    echo [!] First-run dependencies missing. Installing slim SOC deps...
    if not exist ".venv\Scripts\python.exe" (
        "%PY%" -m venv ".venv"
    )
    if exist ".venv\Scripts\python.exe" set "PY=.venv\Scripts\python.exe"
    "%PY%" -m pip install --upgrade pip -q
    "%PY%" -m pip install -r "requirements-soc.txt"
    if errorlevel 1 (
        echo [ERROR] Dependency install failed. Run setup_and_run.bat for full diagnostics.
        pause
        exit /b 1
    )
)
"%PY%" scripts\start_soc.py --auto-interface --open-browser --port 8000 --health-port 8787
if errorlevel 1 pause

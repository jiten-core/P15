@echo off
title DiodeGuard One-Click Setup & Launch
cd /d "%~dp0"
echo ========================================================
echo  DiodeGuard - One-Click Setup & Launch (Windows)
echo  Installs Python/deps (if missing), initializes var/,
echo  and launches http://127.0.0.1:8000 cleanly.
echo  Passive / Read-Only / No Decryption / No Return Path
echo ========================================================
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" -InstallAll -LaunchAfter
if errorlevel 1 (
    echo.
    echo [ERROR] Setup encountered an issue. Review the output above.
    pause
    exit /b 1
)

@echo off
REM DiodeGuard plug-and-play demo launcher (Windows double-click).
cd /d %~dp0
python scripts\run_demo.py %*
pause

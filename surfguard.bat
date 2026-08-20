@echo off
setlocal EnableExtensions

rem =====================================================================
rem  SurfGuard launcher for Windows
rem   - self-elevates to Administrator (required for WireGuard)
rem   - uses the bundled .venv if present, otherwise system Python
rem   - runs surfguard.py and keeps the console open on error
rem =====================================================================

rem --- Resolve the directory containing this script ---
set "SCRIPT_DIR=%~dp0"
cd /d "%SCRIPT_DIR%"

rem --- Relaunch elevated if we are not already Administrator ---
fltmc >nul 2>&1
if %errorlevel% NEQ 0 (
    echo Requesting administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -WorkingDirectory '%SCRIPT_DIR%' -Verb RunAs"
    exit /b 0
)

rem --- Pick the Python interpreter (venv first, then PATH) ---
set "PYTHON=%SCRIPT_DIR%.venv\Scripts\python.exe"
if not exist "%PYTHON%" set "PYTHON=python"

echo Starting SurfGuard...
"%PYTHON%" "%SCRIPT_DIR%surfguard.py"

if errorlevel 1 (
    echo.
    echo SurfGuard exited with an error (code %errorlevel%).
    echo Check data\surfguard.log for details.
    pause
)

endlocal

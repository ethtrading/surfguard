@echo off
setlocal EnableExtensions
cd /d "%~dp0"

rem Relaunch elevated. WireGuard tunnel services require Administrator.
fltmc >nul 2>&1
if %errorlevel% NEQ 0 (
    echo Requesting administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b 0
)

if exist "%~dp0.venv\Scripts\python.exe" (
    set "PY=%~dp0.venv\Scripts\python.exe"
) else (
    set "PY=python"
)

echo Starting SurfGuard...
"%PY%" "%~dp0surfguard.py"
if errorlevel 1 (
    echo.
    echo SurfGuard exited with an error ^(code %errorlevel%^).
    echo If this is the first run, double-click setup.bat first.
    pause
)

endlocal

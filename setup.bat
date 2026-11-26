@echo off
setlocal EnableExtensions
cd /d "%~dp0"

echo ============================================================
echo   SurfGuard - one-time setup
echo ============================================================
echo.

rem ---- 1. Create the Python virtual environment ----
if not exist ".venv\Scripts\python.exe" (
    echo [1/3] Creating virtual environment ^(.venv^)...
    python -m venv .venv
    if errorlevel 1 (
        echo.
        echo ERROR: could not create the virtual environment.
        echo Install Python 3.10+ and make sure "python" is on your PATH.
        pause
        exit /b 1
    )
) else (
    echo [1/3] Virtual environment already exists - skipping.
)

rem ---- 2. Activate it and install dependencies ----
echo [2/3] Installing dependencies from requirements.txt...
call ".venv\Scripts\activate.bat"
pip install -r requirements.txt
if errorlevel 1 (
    echo.
    echo ERROR: dependency installation failed. See the output above.
    pause
    exit /b 1
)

rem ---- 3. Create the Desktop launcher ----
echo [3/3] Creating surfguard.bat on the Desktop...
call :create_launcher

echo.
echo Setup finished.
echo Double-click "surfguard.bat" on your Desktop to start SurfGuard.
echo It asks for Administrator permission, then keeps the last location connected.
pause
exit /b 0


rem ------------------------------------------------------------------
rem  Desktop shortcut that calls the launcher in this folder.
rem  %~dp0 is this setup script's folder, expanded when the block runs.
rem ------------------------------------------------------------------
:create_launcher
set "DESKTOP=%USERPROFILE%\Desktop"
for /f "delims=" %%A in ('powershell -NoProfile -Command "[Environment]::GetFolderPath('Desktop')"') do set "DESKTOP=%%A"

(
    echo @echo off
    echo call "%~dp0surfguard.bat"
) > "%DESKTOP%\surfguard.bat"

echo   Created: %DESKTOP%\surfguard.bat
goto :eof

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
pause
exit /b 0


rem ------------------------------------------------------------------
rem  Writes a self-contained launcher to the user's Desktop.
rem ------------------------------------------------------------------
:create_launcher
set "DESKTOP=%USERPROFILE%\Desktop"
for /f "delims=" %%A in ('powershell -NoProfile -Command "[Environment]::GetFolderPath('Desktop')"') do set "DESKTOP=%%A"

(
    echo @echo off
    echo setlocal EnableExtensions
    echo.
    echo rem ---- SurfGuard launcher ^(created by setup.bat^) ----
    echo cd /d "%~dp0"
    echo.
    echo rem ---- Relaunch elevated if not already Administrator ----
    echo fltmc ^>nul 2^>^&1
    echo if %%errorlevel%% NEQ 0 ^(
    echo     echo Requesting administrator privileges...
    echo     powershell -NoProfile -Command "Start-Process -FilePath '%%~f0' -Verb RunAs"
    echo     exit /b 0
    echo ^)
    echo.
    echo rem ---- Activate the virtual environment ----
    echo if exist ".venv\Scripts\activate.bat" call ".venv\Scripts\activate.bat"
    echo.
    echo echo Starting SurfGuard...
    echo python surfguard.py
    echo if errorlevel 1 ^(
    echo     echo.
    echo     echo SurfGuard exited with an error ^(code %%errorlevel%%^).
    echo     pause
    echo ^)
    echo.
    echo endlocal
) > "%DESKTOP%\surfguard.bat"

echo   Created: %DESKTOP%\surfguard.bat
goto :eof

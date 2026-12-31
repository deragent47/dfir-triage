@echo off
setlocal EnableExtensions
set PYTHONDONTWRITEBYTECODE=1

title Windows DFIR Triage Launcher

:: 1. Check Administrator privileges (required for Security Event Logs & Defender Exclusions)
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo.
    echo [!] Windows DFIR Triage is not running as Administrator.
    echo [!] Requesting elevation so Security Event Logs and Defender Exclusions are accessible...
    echo.
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    if %errorlevel% equ 0 (
        exit /b 0
    )
    echo.
    echo [!] Elevation was cancelled or unavailable. Continuing in Restricted Mode...
    echo.
)

:: 2. Set working directory to this script's folder
cd /d "%~dp0"

echo ============================================================================
echo   Windows DFIR Triage - Smart Launcher
echo ============================================================================
echo.

:: 3. Detect Python (python or py -3)
set "PYTHON_CMD="
call :detect_python
if defined PYTHON_CMD goto :python_ready

:: 4. Python not found -> Install Python 3.12 via PowerShell winget
echo [!] Python 3 was not found in PATH.
echo [*] Installing Python 3.12 via PowerShell winget...
echo.
powershell -NoProfile -ExecutionPolicy Bypass -Command "winget install --id Python.Python.3.12 -e --source winget --accept-package-agreements --accept-source-agreements"
if %errorlevel% neq 0 (
    echo.
    echo [ERROR] Automatic Python installation via winget failed.
    echo         Please install Python 3.12 manually from https://www.python.org/downloads/
    echo         Make sure to check "Add python.exe to PATH", then re-run start_dfir.bat.
    echo.
    pause
    exit /b 1
)

echo.
echo [*] Refreshing PATH from Windows Registry...
for /f "usebackq delims=" %%P in (`powershell -NoProfile -ExecutionPolicy Bypass -Command "[Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [Environment]::GetEnvironmentVariable('Path','User')"`) do (
    set "PATH=%%P"
)

call :detect_python
if not defined PYTHON_CMD (
    echo.
    echo [!] Python 3.12 was installed, but the current console session has not picked up the new PATH yet.
    echo     Please close this window and double-click start_dfir.bat again.
    echo.
    pause
    exit /b 1
)

:python_ready
echo [OK] Using Python command: %PYTHON_CMD%
%PYTHON_CMD% --version

:: 5. Ensure dependencies are installed (fast import check first for instant subsequent launches)
%PYTHON_CMD% -B -c "import fastapi, psutil, uvicorn" >nul 2>&1
if %errorlevel% neq 0 (
    echo.
    echo [*] Required Python dependencies are missing. Installing from requirements.txt...
    set "REQ_FILE="
    if exist "requirements.txt" (
        set "REQ_FILE=requirements.txt"
    ) else if exist "backend\requirements.txt" (
        set "REQ_FILE=backend\requirements.txt"
    )
    if not defined REQ_FILE (
        echo [ERROR] Could not locate requirements.txt or backend\requirements.txt.
        pause
        exit /b 1
    )
    %PYTHON_CMD% -B -m pip install -r "%REQ_FILE%"
    if %errorlevel% neq 0 (
        echo.
        echo [ERROR] Failed to install dependencies from "%REQ_FILE%".
        pause
        exit /b 1
    )
    echo [OK] Dependencies installed successfully.
)

:: 6. Launch Windows DFIR Triage
set "PORT="
for /f "usebackq delims=" %%P in (`%PYTHON_CMD% -B -c "import run; print(run.find_available_port())" 2^>nul`) do set "PORT=%%P"
if not defined PORT set "PORT=8000"
echo.
echo [*] Starting Windows DFIR Triage server (http://127.0.0.1:%PORT%)...
echo [*] Press Ctrl+C to stop the server.
echo.
%PYTHON_CMD% -B run.py
set "EXIT_CODE=%errorlevel%"

if %EXIT_CODE% neq 0 (
    echo.
    echo [ERROR] Windows DFIR Triage exited unexpectedly with code %EXIT_CODE%.
    pause
    exit /b %EXIT_CODE%
)

endlocal
exit /b 0

:detect_python
if exist "%~dp0python\python.exe" (
    set "PYTHON_CMD="%~dp0python\python.exe""
    exit /b 0
)
if exist "%~dp0.venv\Scripts\python.exe" (
    set "PYTHON_CMD="%~dp0.venv\Scripts\python.exe""
    exit /b 0
)
python -B -c "import sys; sys.exit(0)" >nul 2>&1
if %errorlevel% equ 0 (
    set "PYTHON_CMD=python"
    exit /b 0
)
py -3 -B -c "import sys; sys.exit(0)" >nul 2>&1
if %errorlevel% equ 0 (
    set "PYTHON_CMD=py -3"
    exit /b 0
)
exit /b 1

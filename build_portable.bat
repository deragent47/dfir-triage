@echo off
setlocal EnableExtensions EnableDelayedExpansion
set "PYTHONDONTWRITEBYTECODE=1"

echo ============================================================================
echo   Windows DFIR Triage - Portable USB Package Builder (Phase 6B)
echo ============================================================================
echo.

set "ROOT_DIR=%~dp0"
set "DIST_DIR=%ROOT_DIR%dist\dfir-triage-portable"
set "PY_DIR=%DIST_DIR%\python"
set "SITE_PACKAGES=%PY_DIR%\Lib\site-packages"
set "REQ_FILE=%ROOT_DIR%backend\requirements.txt"

if not exist "%REQ_FILE%" (
    echo [ERROR] Requirements file not found: "%REQ_FILE%"
    exit /b 1
)

:: Clean and recreate target directory
echo [*] Preparing target directory: "%DIST_DIR%"
if exist "%DIST_DIR%" (
    rmdir /S /Q "%DIST_DIR%"
    if exist "%DIST_DIR%" (
        echo [ERROR] Failed to clean existing directory: "%DIST_DIR%"
        exit /b 1
    )
)
mkdir "%PY_DIR%"
if errorlevel 1 (
    echo [ERROR] Failed to create target directory: "%PY_DIR%"
    exit /b 1
)

:: ----------------------------------------------------------------------------
:: Step 1: Detect Python 3.13 version, download Embeddable (x64) ZIP, and extract
:: ----------------------------------------------------------------------------
set "PY_VER="
for /f "usebackq delims=" %%V in (`python -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}')" 2^>nul`) do (
    set "DETECTED_VER=%%V"
)

if defined DETECTED_VER (
    echo !DETECTED_VER! | findstr /B /C:"3.13." >nul
    if !errorlevel! equ 0 (
        set "PY_VER=!DETECTED_VER!"
    )
)

if not defined PY_VER (
    set "PY_VER=3.13.2"
    echo [!] Python 3.13.x not detected locally; defaulting to embeddable version !PY_VER!.
) else (
    echo [OK] Detected local Python 3.13 version: !PY_VER!
)

set "PY_ZIP_URL=https://www.python.org/ftp/python/!PY_VER!/python-!PY_VER!-embed-amd64.zip"
set "PY_ZIP_PATH=%TEMP%\python-!PY_VER!-embed-amd64.zip"

echo [*] Downloading Python !PY_VER! Embeddable (x64)...
echo     URL: !PY_ZIP_URL!
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
    "$ErrorActionPreference = 'Stop'; [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; Invoke-WebRequest -Uri $env:PY_ZIP_URL -OutFile $env:PY_ZIP_PATH -UseBasicParsing"
if errorlevel 1 (
    echo [ERROR] Failed to download Python embeddable package from: !PY_ZIP_URL!
    if exist "!PY_ZIP_PATH!" del /F /Q "!PY_ZIP_PATH!" >nul 2>&1
    exit /b 1
)

echo [*] Extracting embeddable Python to "%PY_DIR%"...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
    "$ErrorActionPreference = 'Stop'; Expand-Archive -Path $env:PY_ZIP_PATH -DestinationPath $env:PY_DIR -Force"
set "EXTRACT_ERR=!errorlevel!"
if exist "!PY_ZIP_PATH!" del /F /Q "!PY_ZIP_PATH!" >nul 2>&1
if !EXTRACT_ERR! neq 0 (
    echo [ERROR] Failed to extract Python embeddable archive.
    exit /b 1
)

:: ----------------------------------------------------------------------------
:: Step 2: Patch python313._pth (enable import site, Lib\site-packages, and ..)
:: ----------------------------------------------------------------------------
set "PTH_FILE=%PY_DIR%\python313._pth"
if not exist "%PTH_FILE%" (
    echo [ERROR] Expected path configuration file not found: "%PTH_FILE%"
    exit /b 1
)

echo [*] Patching "%PTH_FILE%" (enabling import site, Lib\site-packages, and ..)...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
    "$ErrorActionPreference = 'Stop';" ^
    "$pth = $env:PTH_FILE;" ^
    "$raw = Get-Content -Path $pth;" ^
    "$lines = New-Object System.Collections.Generic.List[string];" ^
    "$hasImportSite = $false;" ^
    "foreach ($line in $raw) {" ^
    "  if ($line -match '^\s*#?\s*import\s+site\s*$') { $hasImportSite = $true; continue }" ^
    "  $lines.Add($line)" ^
    "}" ^
    "if (-not ($lines -contains 'Lib\site-packages')) { $lines.Add('Lib\site-packages') }" ^
    "if (-not ($lines -contains '..')) { $lines.Add('..') }" ^
    "$lines.Add('import site');" ^
    "[System.IO.File]::WriteAllLines($pth, $lines)"
if errorlevel 1 (
    echo [ERROR] Failed to patch "%PTH_FILE%".
    exit /b 1
)

:: ----------------------------------------------------------------------------
:: Step 3: Install dependencies directly into portable Lib\site-packages
:: ----------------------------------------------------------------------------
if not exist "%SITE_PACKAGES%" mkdir "%SITE_PACKAGES%"
echo [*] Installing dependencies from "%REQ_FILE%" into "%SITE_PACKAGES%"...
python -m pip install --no-cache-dir --target "%SITE_PACKAGES%" -r "%REQ_FILE%"
if errorlevel 1 (
    echo [ERROR] Failed to install Python dependencies into portable package.
    exit /b 1
)

:: ----------------------------------------------------------------------------
:: Step 4: Clean-copy application files (backend, frontend + vendor, launchers)
:: ----------------------------------------------------------------------------
echo [*] Copying application files (excluding .git, .venv, tests, __pycache__, .env, logs)...

:: Copy backend\ (excluding __pycache__, tests, *.pyc, .env, *.log)
robocopy "%ROOT_DIR%backend" "%DIST_DIR%\backend" /E /XD __pycache__ tests .git .venv venv dist .pytest_cache /XF *.pyc *.pyo *.log .env .env.* /NFL /NDL /NJH /NJS /NC /NS
if errorlevel 8 (
    echo [ERROR] Failed to copy backend directory.
    exit /b 1
)

:: Copy frontend\ (including index.html and vendor\)
robocopy "%ROOT_DIR%frontend" "%DIST_DIR%\frontend" /E /XD __pycache__ tests .git .venv venv dist .pytest_cache /XF *.pyc *.pyo *.log .env .env.* /NFL /NDL /NJH /NJS /NC /NS
if errorlevel 8 (
    echo [ERROR] Failed to copy frontend directory.
    exit /b 1
)

if not exist "%DIST_DIR%\frontend\vendor" (
    echo [ERROR] Expected frontend\vendor directory missing in portable build.
    exit /b 1
)

:: Copy root launcher and entrypoint
copy /Y "%ROOT_DIR%start_dfir.bat" "%DIST_DIR%\start_dfir.bat" >nul
if errorlevel 1 (
    echo [ERROR] Failed to copy start_dfir.bat.
    exit /b 1
)

if exist "%ROOT_DIR%run.py" (
    copy /Y "%ROOT_DIR%run.py" "%DIST_DIR%\run.py" >nul
    if errorlevel 1 (
        echo [ERROR] Failed to copy run.py.
        exit /b 1
    )
)

:: ----------------------------------------------------------------------------
:: Step 5: Write README_PORTABLE.txt and run embedded Python smoke test
:: ----------------------------------------------------------------------------
set "README_FILE=%DIST_DIR%\README_PORTABLE.txt"
(
    echo ============================================================================
    echo Windows DFIR Triage - Portable Edition ^(Air-Gapped / USB Ready^)
    echo ============================================================================
    echo.
    echo [EN] Quick Start:
    echo   1. Copy this entire folder to a USB drive or target Windows 10/11 ^(x64^) host.
    echo   2. Double-click start_dfir.bat ^(accept UAC elevation for full DFIR telemetry^).
    echo   3. No internet connection or Python installation is required.
    echo   4. Operates RAM-only with PYTHONDONTWRITEBYTECODE=1 ^(no __pycache__ disk writes^).
    echo.
    echo [TR] Hizli Kullanim:
    echo   1. Bu klasorun tamamini bir USB bellege veya hedef Windows 10/11 ^(x64^) makineye kopyalayin.
    echo   2. start_dfir.bat dosyasina cift tiklayin ^(tam DFIR erisimi icin UAC onayini verin^).
    echo   3. Internet baglantisi veya Python kurulumu gerektirmez.
    echo   4. PYTHONDONTWRITEBYTECODE=1 ile RAM odakli calisir ^(USB'ye __pycache__ yazmaz^).
) > "%README_FILE%"

echo [*] Running portable Python smoke test...
set "SMOKE_RESULT="
for /f "usebackq delims=" %%S in (`"%DIST_DIR%\python\python.exe" -B -c "import fastapi, uvicorn, psutil; print('PORTABLE_OK')"`) do (
    set "SMOKE_RESULT=%%S"
)

if /I not "!SMOKE_RESULT!"=="PORTABLE_OK" (
    echo [ERROR] Portable smoke test failed. Expected PORTABLE_OK, got: "!SMOKE_RESULT!"
    exit /b 1
)

echo [OK] Smoke test passed: !SMOKE_RESULT!
echo.

for /f "usebackq delims=" %%B in (`powershell -NoProfile -ExecutionPolicy Bypass -Command "[math]::Round(((Get-ChildItem -LiteralPath $env:DIST_DIR -Recurse -File | Measure-Object -Property Length -Sum).Sum / 1MB), 2)"`) do (
    set "PKG_SIZE_MB=%%B"
)

echo ============================================================================
echo [SUCCESS] Portable DFIR Triage package built successfully!
echo   Output Directory : "%DIST_DIR%"
echo   Total Size       : !PKG_SIZE_MB! MB
echo ============================================================================

endlocal
exit /b 0

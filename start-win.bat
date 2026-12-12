@echo off
rem ============================================================
rem  NetSentinel - first-run installer / launcher
rem  1) checks Python and Flask
rem  2) installs Flask if missing
rem  3) starts the tray app in the background, then closes this window
rem
rem  For daily use, double-click NetSentinel.vbs instead:
rem  it starts silently with no window at all.
rem ============================================================
setlocal
cd /d "%~dp0"

where python >nul 2>nul
if errorlevel 1 (
  echo.
  echo [ERROR] Python not found in PATH.
  echo.
  echo   Windows 7 supports Python up to 3.8.10.
  echo   Download: https://www.python.org/downloads/release/python-3810/
  echo   Installer: Windows x86-64 executable installer
  echo   IMPORTANT: tick "Add Python 3.8 to PATH" during setup.
  echo.
  pause
  exit /b 1
)

python -c "import flask" >nul 2>nul
if errorlevel 1 (
  echo [NetSentinel] Flask not installed, installing dependencies...
  python -m pip install -r requirements.txt
  if errorlevel 1 (
    echo.
    echo [ERROR] pip install failed. If this PC has no internet access,
    echo         download the wheels on another PC and copy them here:
    echo           pip download flask -d wheels
    echo           python -m pip install --no-index --find-links wheels flask
    echo.
    pause
    exit /b 1
  )
)

echo [NetSentinel] Starting in background...
wscript //nologo "%~dp0NetSentinel.vbs"
rem Give the tray a moment to appear, then close this window.
ping -n 2 127.0.0.1 >nul
exit /b 0

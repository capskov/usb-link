@echo off
setlocal
REM CAP Secure USB/IP — Windows Companion Launcher
REM Requires Python 3.10+ and unmodified Microsoft-signed usbip-win2 (usbip.exe) in PATH.
set "REPO_ROOT=%~dp0.."
set "PYTHONPATH=%REPO_ROOT%;%PYTHONPATH%"
if "%~1"=="" (
    python -m cap_usbip.client interactive
) else (
    python -m cap_usbip.client %*
)
endlocal

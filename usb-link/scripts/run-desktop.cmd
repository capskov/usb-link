@echo off
REM User-mode launcher only. No install or change to the signed USB/IP driver.
where pythonw.exe >nul 2>&1 || (echo Python 3.10+ with Tk is required. & pause & exit /b 1)
start "" pythonw.exe "%~dp0CAP-USBIP-Desktop.pyz" %*

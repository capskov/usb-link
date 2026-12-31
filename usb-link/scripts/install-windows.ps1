# User-level source install from the unpacked USB-Link source directory.
param([string]$Python="python",[string]$InstallDir=(Join-Path $env:LOCALAPPDATA "USB-Link-Source"))
$ErrorActionPreference="Stop"
$Root=(Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if(Test-Path -LiteralPath $InstallDir){throw "Install directory exists; choose a new path to avoid overwriting."}
& $Python -c "import sys; assert sys.version_info >= (3,10)"
if($LASTEXITCODE -ne 0){throw "Install official Python 3.10+ first."}
& $Python -m venv $InstallDir
if($LASTEXITCODE -ne 0){throw "venv failed"}
$Py=Join-Path $InstallDir "Scripts\python.exe"
& $Py -m pip install "$Root[desktop]"
if($LASTEXITCODE -ne 0){throw "Install failed; check official package access."}
$Run=Join-Path $InstallDir "Scripts\cap-usbip-desktop.exe"
Write-Host "USB Link installed. Run: $Run"
Write-Host "Install the signed upstream usbip-win2 driver separately, then import your administrator's authorization bundle."
if(-not (Get-Command usbip.exe -ErrorAction SilentlyContinue)){Write-Warning "usbip.exe not on PATH; follow the upstream install guide or launch USB Link with --usbip <absolute path>."}

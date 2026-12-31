# Portable Windows x64 desktop; no driver install, no production configuration.
param([string]$Python="python",[string]$Out="")
$ErrorActionPreference="Stop"
$Root=(Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if(!$Out){$Out=Join-Path $Root "build-output"}
$Out=[IO.Path]::GetFullPath($Out)
if(Test-Path -LiteralPath $Out){throw "Output exists; choose a new directory."}
& $Python -B -c "import PySide6,PyInstaller; print(PySide6.__version__, PyInstaller.__version__)"
if($LASTEXITCODE -ne 0){throw "Install PySide6 and PyInstaller from official packages first."}
New-Item -ItemType Directory -Path $Out | Out-Null
& $Python -B -m PyInstaller --clean --onedir --windowed --name USB-Link --paths $Root --distpath $Out --workpath (Join-Path $Out "work") --specpath $Out --add-data "$(Join-Path $Root 'cap_usbip/assets');cap_usbip/assets" --icon (Join-Path $Root "cap_usbip/assets/cap-usbip.ico") (Join-Path $PSScriptRoot "desktop_qt_entry.py")
if($LASTEXITCODE -ne 0){throw "Build failed"}
Write-Host "Portable client: $Out\USB-Link\USB-Link.exe"
Write-Host "Before redistributing, include corresponding third-party notices, license terms, and ability to replace LGPL shared libraries. Driver is separate."

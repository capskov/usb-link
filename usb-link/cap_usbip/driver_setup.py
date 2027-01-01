"""Discover and install only the pinned, unmodified upstream Windows core."""
from __future__ import annotations
import asyncio
import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path
from cap_usbip.client import ClientError

DRIVER_FILE = "USBip-0.9.8.1-x64.exe"
DRIVER_SHA256 = "38cad6d4432b52d5bb9409d9ad03b72fdffc4ada4cd3a48fbeca1a2752a8518a"
INSTALL_ARGS = ("/TYPE=compact", "/COMPONENTS=main,client", "/TASKS=vcredist",
                "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART")

def resolve_driver(requested="usbip.exe", *, environ=None, platform=None):
    """Find an explicit CLI, then the ordinary vendor installation, then PATH."""
    env = os.environ if environ is None else environ
    platform = sys.platform if platform is None else platform
    req = Path(requested)
    if req.is_absolute() or req.parent != Path("."):
        return str(req) if req.is_file() else None
    if platform == "win32":
        for root in dict.fromkeys(env.get(k) for k in ("ProgramW6432","ProgramFiles","ProgramFiles(x86)") if env.get(k)):
            p = Path(root)/"USBip"/"usbip.exe"
            if p.is_file():return str(p)
    return shutil.which(requested)

def bundled_installer(root=None):
    base = Path(root) if root is not None else (Path(sys.executable).parent if getattr(sys,"frozen",False) else Path(__file__).resolve().parents[1])
    candidate = base/"Drivers"/DRIVER_FILE
    return candidate if candidate.is_file() else None

def verified_installer(path):
    if path is None or not Path(path).is_file():
        raise ClientError("缺少原厂核心安装包，请使用完整 USB Link 安装包。")
    with Path(path).open("rb") as f:
        sha=hashlib.sha256()
        for block in iter(lambda:f.read(1024*1024),b""):
            sha.update(block)
    if sha.hexdigest()!=DRIVER_SHA256:
        raise ClientError("原厂安装包校验失败，已停止安装。")
    return Path(path).resolve()

async def install_windows_driver(path):
    if sys.platform!="win32":raise ClientError("仅支持 Windows 安装核心驱动")
    path=verified_installer(path)
    # No PowerShell source interpolation from filenames. UAC remains mandatory.
    env=dict(os.environ,USB_LINK_DRIVER_INSTALLER=str(path))
    script="$ErrorActionPreference='Stop'; $p=Start-Process -FilePath $env:USB_LINK_DRIVER_INSTALLER -ArgumentList "+",".join("'"+a+"'" for a in INSTALL_ARGS)+" -Verb RunAs -Wait -PassThru; exit $p.ExitCode"
    powershell = str(Path(os.environ.get("SystemRoot",r"C:\Windows"))/"System32"/"WindowsPowerShell"/"v1.0"/"powershell.exe")
    proc=await asyncio.create_subprocess_exec(powershell,"-NoProfile","-NonInteractive","-Command",script,
                env=env,creationflags=subprocess.CREATE_NO_WINDOW)
    rc=await proc.wait()
    if rc not in (0,3010):raise ClientError("核心驱动安装未完成（退出码 %d），可再次尝试。" % rc)
    return rc

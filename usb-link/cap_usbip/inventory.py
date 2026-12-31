"""Read-only observation of registered Linux USB/IP devices.

Never writes sysfs or uses a shell. An excluded DEVLIST entry is not proof
that a physical device is unplugged. Labels are authoritative server metadata.
"""
from dataclasses import dataclass
from pathlib import Path
from typing import Optional
from cap_usbip.protocol import validate_busid

@dataclass(frozen=True)
class Observation:
    vid_pid: str
    product: Optional[str]
    serial: Optional[str]
    status: Optional[int]

def observe(busid: str, root: Path = Path("/sys/bus/usb/devices")) -> Optional[Observation]:
    base = root / validate_busid(busid)
    def attr(name: str) -> Optional[str]:
        try:
            value = (base / name).read_text(encoding="utf-8", errors="replace").strip()
            return value or None
        except OSError:
            return None
    vid, pid = attr("idVendor"), attr("idProduct")
    if not vid or not pid:
        return None
    try:
        status = int(attr("usbip_status") or "")
    except ValueError:
        status = None
    return Observation(f"{vid}:{pid}".lower(), attr("product"), attr("serial"), status)

def matches(observation: Optional[Observation], expected_vid_pid: Optional[str],
            product: Optional[str], serial: Optional[str]) -> bool:
    if observation is None:
        return not (product or serial)
    return ((not expected_vid_pid or observation.vid_pid == expected_vid_pid)
            and (not product or observation.product == product)
            and (not serial or observation.serial == serial))

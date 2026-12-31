"""Byte-accurate USB/IP v1.1.1 / v1.0.0 wire protocol parser, validator, and serializer.

Reference: Linux kernel Documentation/usb/usbip_protocol.rst.
All header fields are big-endian (network byte order).
"""

from __future__ import annotations

import asyncio
import re
import struct
from dataclasses import dataclass, field
from typing import Iterable, List, Tuple

USBIP_VERSION_1_1_1 = 0x0111
USBIP_VERSION_1_0_0 = 0x0100
SUPPORTED_VERSIONS = frozenset({USBIP_VERSION_1_1_1, USBIP_VERSION_1_0_0})

OP_REQ_DEVLIST = 0x8005
OP_REP_DEVLIST = 0x0005
OP_REQ_IMPORT = 0x8003
OP_REP_IMPORT = 0x0003

USBIP_CMD_SUBMIT = 0x00000001
USBIP_CMD_UNLINK = 0x00000002
USBIP_RET_SUBMIT = 0x00000003
USBIP_RET_UNLINK = 0x00000004

STATUS_OK = 0
STATUS_ERROR = 1

OP_COMMON_STRUCT = struct.Struct("!HHI")  # version(2), code(2), status(4) = 8 bytes
DEVLIST_COUNT_STRUCT = struct.Struct("!I")  # num_devices(4)
DEVICE_STRUCT = struct.Struct("!256s32sIIIHHHBBBBBB")  # 312 bytes (0x138)
INTERFACE_STRUCT = struct.Struct("!BBBB")  # 4 bytes

MAX_DEVICES_IN_LIST = 256
MAX_INTERFACES_PER_DEVICE = 64
BUSID_MAX_LEN = 31
BUSID_RE = re.compile(r"^[0-9]+-[0-9]+(\.[0-9]+)*(:[0-9]+\.[0-9]+)?$")


class ProtocolError(ValueError):
    """Raised when an incoming USB/IP PDU is malformed or violates protocol limits."""


@dataclass(frozen=True)
class UsbInterface:
    bInterfaceClass: int
    bInterfaceSubClass: int
    bInterfaceProtocol: int
    padding: int = 0

    def to_bytes(self) -> bytes:
        return INTERFACE_STRUCT.pack(
            self.bInterfaceClass & 0xFF,
            self.bInterfaceSubClass & 0xFF,
            self.bInterfaceProtocol & 0xFF,
            self.padding & 0xFF,
        )


@dataclass(frozen=True)
class UsbDevice:
    path: str
    busid: str
    busnum: int
    devnum: int
    speed: int
    idVendor: int
    idProduct: int
    bcdDevice: int
    bDeviceClass: int
    bDeviceSubClass: int
    bDeviceProtocol: int
    bConfigurationValue: int
    bNumConfigurations: int
    interfaces: Tuple[UsbInterface, ...] = field(default_factory=tuple)

    @property
    def vid_pid(self) -> str:
        return f"{self.idVendor:04x}:{self.idProduct:04x}"

    def to_device_bytes(self) -> bytes:
        path_b = self.path.encode("utf-8")[:255]
        busid_b = self.busid.encode("ascii")[:31]
        return DEVICE_STRUCT.pack(
            path_b.ljust(256, b"\x00"),
            busid_b.ljust(32, b"\x00"),
            self.busnum,
            self.devnum,
            self.speed,
            self.idVendor,
            self.idProduct,
            self.bcdDevice,
            self.bDeviceClass,
            self.bDeviceSubClass,
            self.bDeviceProtocol,
            self.bConfigurationValue,
            self.bNumConfigurations,
            len(self.interfaces),
        )

    def to_devlist_entry_bytes(self) -> bytes:
        return self.to_device_bytes() + b"".join(iface.to_bytes() for iface in self.interfaces)


def validate_busid(busid: str) -> str:
    """Validate a Linux USB/IP busid (e.g. '1-2', '3-1.4')."""
    if not isinstance(busid, str) or not busid or len(busid) > BUSID_MAX_LEN:
        raise ProtocolError("Invalid busid length")
    if not BUSID_RE.match(busid):
        raise ProtocolError(f"Malformed busid: {busid!r}")
    return busid


def decode_c_string(raw: bytes, *, ascii_only: bool = False) -> str:
    """Decode a NUL-terminated fixed-width byte buffer."""
    nul_idx = raw.find(b"\x00")
    trimmed = raw if nul_idx == -1 else raw[:nul_idx]
    try:
        return trimmed.decode("ascii" if ascii_only else "utf-8")
    except UnicodeDecodeError as exc:
        raise ProtocolError("Invalid string encoding in USB/IP header") from exc


def pack_op_req_devlist(version: int = USBIP_VERSION_1_1_1) -> bytes:
    return OP_COMMON_STRUCT.pack(version, OP_REQ_DEVLIST, STATUS_OK)


def pack_op_rep_devlist(
    devices: Iterable[UsbDevice],
    version: int = USBIP_VERSION_1_1_1,
    status: int = STATUS_OK,
) -> bytes:
    dev_list = list(devices)
    header = OP_COMMON_STRUCT.pack(version, OP_REP_DEVLIST, status)
    if status != STATUS_OK:
        return header + DEVLIST_COUNT_STRUCT.pack(0)
    body = b"".join(dev.to_devlist_entry_bytes() for dev in dev_list)
    return header + DEVLIST_COUNT_STRUCT.pack(len(dev_list)) + body


def pack_op_req_import(busid: str, version: int = USBIP_VERSION_1_1_1) -> bytes:
    validated = validate_busid(busid)
    busid_bytes = validated.encode("ascii").ljust(32, b"\x00")
    return OP_COMMON_STRUCT.pack(version, OP_REQ_IMPORT, STATUS_OK) + busid_bytes


def pack_op_rep_import_error(
    version: int = USBIP_VERSION_1_1_1, status: int = STATUS_ERROR
) -> bytes:
    return OP_COMMON_STRUCT.pack(version, OP_REP_IMPORT, status)


def pack_op_rep_import_ok(device: UsbDevice, version: int = USBIP_VERSION_1_1_1) -> bytes:
    return OP_COMMON_STRUCT.pack(version, OP_REP_IMPORT, STATUS_OK) + device.to_device_bytes()


async def _read_exact(
    reader: asyncio.StreamReader, n: int, timeout: float = 10.0
) -> bytes:
    try:
        return await asyncio.wait_for(reader.readexactly(n), timeout=timeout)
    except asyncio.IncompleteReadError as exc:
        raise ProtocolError(f"Truncated USB/IP message (expected {n} bytes, got {len(exc.partial)})") from exc
    except asyncio.TimeoutError as exc:
        raise ProtocolError("Timed out reading USB/IP header") from exc


async def read_op_common(
    reader: asyncio.StreamReader, timeout: float = 10.0
) -> Tuple[int, int, int]:
    """Read and validate the 8-byte USB/IP op_common header."""
    raw = await _read_exact(reader, OP_COMMON_STRUCT.size, timeout=timeout)
    version, code, status = OP_COMMON_STRUCT.unpack(raw)
    if version not in SUPPORTED_VERSIONS:
        raise ProtocolError(f"Unsupported USB/IP version: 0x{version:04x}")
    return version, code, status


async def read_import_busid(reader: asyncio.StreamReader, timeout: float = 10.0) -> str:
    """Read and strictly validate the 32-byte busid following OP_REQ_IMPORT."""
    raw = await _read_exact(reader, 32, timeout=timeout)
    if b"\x00" not in raw:
        raise ProtocolError("OP_REQ_IMPORT busid is not NUL-terminated")
    busid = decode_c_string(raw, ascii_only=True)
    return validate_busid(busid)


def _unpack_device(raw: bytes, interfaces: Tuple[UsbInterface, ...] = ()) -> Tuple[UsbDevice, int]:
    (
        path_raw,
        busid_raw,
        busnum,
        devnum,
        speed,
        id_vendor,
        id_product,
        bcd_device,
        b_dev_class,
        b_dev_subclass,
        b_dev_proto,
        b_cfg_val,
        b_num_cfg,
        b_num_ifaces,
    ) = DEVICE_STRUCT.unpack(raw)
    path = decode_c_string(path_raw)
    busid = validate_busid(decode_c_string(busid_raw, ascii_only=True))
    dev = UsbDevice(
        path=path,
        busid=busid,
        busnum=busnum,
        devnum=devnum,
        speed=speed,
        idVendor=id_vendor,
        idProduct=id_product,
        bcdDevice=bcd_device,
        bDeviceClass=b_dev_class,
        bDeviceSubClass=b_dev_subclass,
        bDeviceProtocol=b_dev_proto,
        bConfigurationValue=b_cfg_val,
        bNumConfigurations=b_num_cfg,
        interfaces=interfaces,
    )
    return dev, b_num_ifaces


async def read_op_rep_devlist(
    reader: asyncio.StreamReader, timeout: float = 10.0
) -> Tuple[int, int, List[UsbDevice]]:
    """Read an OP_REP_DEVLIST response from upstream usbipd."""
    version, code, status = await read_op_common(reader, timeout=timeout)
    if code != OP_REP_DEVLIST:
        raise ProtocolError(f"Expected OP_REP_DEVLIST (0x0005), got 0x{code:04x}")
    (count,) = DEVLIST_COUNT_STRUCT.unpack(await _read_exact(reader, 4, timeout=timeout))
    if status != STATUS_OK:
        return version, status, []
    if count > MAX_DEVICES_IN_LIST:
        raise ProtocolError(f"Excessive device count in OP_REP_DEVLIST: {count}")

    devices: List[UsbDevice] = []
    for _ in range(count):
        raw_dev = await _read_exact(reader, DEVICE_STRUCT.size, timeout=timeout)
        dev, num_ifaces = _unpack_device(raw_dev)
        if num_ifaces > MAX_INTERFACES_PER_DEVICE:
            raise ProtocolError(f"Excessive interface count: {num_ifaces}")
        ifaces: List[UsbInterface] = []
        for _ in range(num_ifaces):
            raw_if = await _read_exact(reader, INTERFACE_STRUCT.size, timeout=timeout)
            c, sc, p, pad = INTERFACE_STRUCT.unpack(raw_if)
            ifaces.append(UsbInterface(c, sc, p, pad))
        devices.append(
            UsbDevice(
                path=dev.path,
                busid=dev.busid,
                busnum=dev.busnum,
                devnum=dev.devnum,
                speed=dev.speed,
                idVendor=dev.idVendor,
                idProduct=dev.idProduct,
                bcdDevice=dev.bcdDevice,
                bDeviceClass=dev.bDeviceClass,
                bDeviceSubClass=dev.bDeviceSubClass,
                bDeviceProtocol=dev.bDeviceProtocol,
                bConfigurationValue=dev.bConfigurationValue,
                bNumConfigurations=dev.bNumConfigurations,
                interfaces=tuple(ifaces),
            )
        )
    return version, status, devices


async def read_op_rep_import(
    reader: asyncio.StreamReader, timeout: float = 10.0
) -> Tuple[int, int, UsbDevice | None]:
    """Read an OP_REP_IMPORT response from upstream usbipd."""
    version, code, status = await read_op_common(reader, timeout=timeout)
    if code != OP_REP_IMPORT:
        raise ProtocolError(f"Expected OP_REP_IMPORT (0x0003), got 0x{code:04x}")
    if status != STATUS_OK:
        return version, status, None
    raw_dev = await _read_exact(reader, DEVICE_STRUCT.size, timeout=timeout)
    dev, _ = _unpack_device(raw_dev)
    return version, status, dev

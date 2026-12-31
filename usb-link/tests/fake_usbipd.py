"""Synthetic Linux usbipd server fixture (127.0.0.1 only, zero real USB hardware).

Implements byte-accurate OP_REQ_DEVLIST / OP_REP_DEVLIST, OP_REQ_IMPORT / OP_REP_IMPORT,
and a synthetic 48-byte USBIP_CMD_SUBMIT -> USBIP_RET_SUBMIT echo loop for integration tests.
"""

from __future__ import annotations

import asyncio
import struct
from typing import Dict, List, Optional

from cap_usbip.protocol import (
    OP_REQ_DEVLIST,
    OP_REQ_IMPORT,
    STATUS_ERROR,
    STATUS_OK,
    USBIP_CMD_SUBMIT,
    USBIP_RET_SUBMIT,
    ProtocolError,
    UsbDevice,
    UsbInterface,
    pack_op_rep_devlist,
    pack_op_rep_import_error,
    pack_op_rep_import_ok,
    read_import_busid,
    read_op_common,
)

# 48-byte USB/IP URB header (big-endian):
# command(4), seqnum(4), devid(4), direction(4), ep(4),
# field5(4: flags/status), length(4), start_frame(4), num_packets(4), interval/error(4), setup(8)
URB_HEADER_STRUCT = struct.Struct("!IIIIIIIIII8s")


def make_synthetic_device(
    *,
    busid: str,
    id_vendor: int,
    id_product: int,
    busnum: int = 1,
    devnum: int = 2,
) -> UsbDevice:
    return UsbDevice(
        path=f"/sys/devices/pci0000:00/0000:00:14.0/usb{busnum}/{busid}",
        busid=busid,
        busnum=busnum,
        devnum=devnum,
        speed=2,  # USB_SPEED_FULL
        idVendor=id_vendor,
        idProduct=id_product,
        bcdDevice=0x0100,
        bDeviceClass=0x00,
        bDeviceSubClass=0x00,
        bDeviceProtocol=0x00,
        bConfigurationValue=1,
        bNumConfigurations=1,
        interfaces=(UsbInterface(0x03, 0x00, 0x00, 0x00),),
    )


class SyntheticUsbipd:
    """In-process synthetic usbipd speaking real USB/IP v1.1.1 over 127.0.0.1."""

    def __init__(self, devices: List[UsbDevice]) -> None:
        self.devices: Dict[str, UsbDevice] = {d.busid: d for d in devices}
        self.devlist_requests: int = 0
        self.import_requests: List[str] = []
        self.active_imports: Dict[str, asyncio.StreamWriter] = {}
        self._server: Optional[asyncio.AbstractServer] = None

    @property
    def port(self) -> int:
        assert self._server is not None and self._server.sockets
        return int(self._server.sockets[0].getsockname()[1])

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, host="127.0.0.1", port=0)

    async def stop(self) -> None:
        self.drop_active_imports()
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    def drop_active_imports(self) -> None:
        for w in list(self.active_imports.values()):
            try:
                w.close()
            except Exception:
                pass
        self.active_imports.clear()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        imported_busid: Optional[str] = None
        try:
            version, code, _status = await read_op_common(reader, timeout=5.0)
            if code == OP_REQ_DEVLIST:
                self.devlist_requests += 1
                writer.write(pack_op_rep_devlist([d for d in self.devices.values() if d.busid not in self.active_imports], version=version, status=STATUS_OK))
                await writer.drain()
                return

            if code == OP_REQ_IMPORT:
                busid = await read_import_busid(reader, timeout=5.0)
                self.import_requests.append(busid)
                dev = self.devices.get(busid)
                if dev is None or busid in self.active_imports:
                    writer.write(pack_op_rep_import_error(version=version, status=STATUS_ERROR))
                    await writer.drain()
                    return
                imported_busid = busid
                self.active_imports[busid] = writer
                writer.write(pack_op_rep_import_ok(dev, version=version))
                await writer.drain()

                # Synthetic URB echo loop: echoes payload back with USBIP_RET_SUBMIT
                while True:
                    hdr = await reader.readexactly(URB_HEADER_STRUCT.size)
                    (
                        cmd,
                        seqnum,
                        devid,
                        direction,
                        ep,
                        _flags,
                        length,
                        start_frame,
                        num_packets,
                        _interval,
                        setup,
                    ) = URB_HEADER_STRUCT.unpack(hdr)
                    if cmd != USBIP_CMD_SUBMIT:
                        break
                    payload = await reader.readexactly(length) if length > 0 else b""
                    reply_hdr = URB_HEADER_STRUCT.pack(
                        USBIP_RET_SUBMIT,
                        seqnum,
                        devid,
                        direction,
                        ep,
                        0,  # status OK
                        len(payload),
                        start_frame,
                        num_packets,
                        0,
                        setup,
                    )
                    writer.write(reply_hdr + payload)
                    await writer.drain()
        except (ProtocolError, asyncio.IncompleteReadError, OSError, asyncio.CancelledError):
            pass
        finally:
            if imported_busid is not None and self.active_imports.get(imported_busid) is writer:
                del self.active_imports[imported_busid]
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

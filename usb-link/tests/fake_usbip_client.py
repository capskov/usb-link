"""Synthetic USB/IP client/driver fixture for testing loopback bridge & gateway."""

from __future__ import annotations

import asyncio
import ssl
from typing import List, Optional, Tuple

from cap_usbip.protocol import (
    USBIP_CMD_SUBMIT,
    USBIP_RET_SUBMIT,
    USBIP_VERSION_1_1_1,
    UsbDevice,
    pack_op_req_devlist,
    pack_op_req_import,
    read_op_rep_devlist,
    read_op_rep_import,
)
from tests.fake_usbipd import URB_HEADER_STRUCT


async def request_devlist(
    host: str,
    port: int,
    *,
    ssl_ctx: Optional[ssl.SSLContext] = None,
    server_hostname: Optional[str] = None,
) -> Tuple[int, int, List[UsbDevice]]:
    reader, writer = await asyncio.open_connection(
        host, port, ssl=ssl_ctx, server_hostname=server_hostname if ssl_ctx else None
    )
    try:
        writer.write(pack_op_req_devlist(USBIP_VERSION_1_1_1))
        await writer.drain()
        return await read_op_rep_devlist(reader, timeout=5.0)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def open_import_session(
    host: str,
    port: int,
    busid: str,
    *,
    ssl_ctx: Optional[ssl.SSLContext] = None,
    server_hostname: Optional[str] = None,
) -> Tuple[int, Optional[UsbDevice], asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer = await asyncio.open_connection(
        host, port, ssl=ssl_ctx, server_hostname=server_hostname if ssl_ctx else None
    )
    writer.write(pack_op_req_import(busid, USBIP_VERSION_1_1_1))
    await writer.drain()
    _ver, status, dev = await read_op_rep_import(reader, timeout=5.0)
    return status, dev, reader, writer


async def submit_urb_and_verify_echo(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    *,
    seqnum: int,
    payload: bytes,
) -> bytes:
    hdr = URB_HEADER_STRUCT.pack(
        USBIP_CMD_SUBMIT,
        seqnum,
        0x00010002,
        0,
        1,
        0,
        len(payload),
        0,
        0,
        0,
        b"\x00" * 8,
    )
    writer.write(hdr + payload)
    await writer.drain()

    rep_hdr = await asyncio.wait_for(reader.readexactly(URB_HEADER_STRUCT.size), timeout=5.0)
    cmd, rep_seq, _devid, _dir, _ep, status, actual_len, *_ = URB_HEADER_STRUCT.unpack(rep_hdr)
    assert cmd == USBIP_RET_SUBMIT, f"Expected USBIP_RET_SUBMIT, got 0x{cmd:08x}"
    assert rep_seq == seqnum, f"seqnum mismatch: {rep_seq} != {seqnum}"
    assert status == 0, f"URB status error: {status}"
    data = await asyncio.wait_for(reader.readexactly(actual_len), timeout=5.0)
    return data

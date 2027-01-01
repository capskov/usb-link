"""Scoped TLS 1.3 mTLS USB/IP server gateway.

Security invariants:
1. Loopback-only upstream: connects ONLY to 127.0.0.1 / ::1 (local usbipd), never LAN/arbitrary targets.
2. Mutual TLS (TLS 1.3 default) + X.509 SHA-256 fingerprint pinning + live revocation.
3. Strict ALPN separation: `cap-usbip-ctrl/1` (device/occupancy queries) and `cap-usbip-usbip/1` (filtered USB/IP).
4. L7 USB/IP enforcement: filters OP_REQ_DEVLIST and authorizes OP_REQ_IMPORT per client + per device.
5. Exclusive occupancy lock: prevents concurrent double-import and releases cleanly on disconnect/revocation.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import ipaddress
import json
import logging
import os
import signal
import secrets
import ssl
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Optional, Set, Tuple

from cap_usbip import ALPN_CTRL, ALPN_USBIP, SUPPORTED_ALPN
from cap_usbip.policy import ClientRecord, DeviceRecord, PolicyError, PolicyStore, utc_now_iso
from cap_usbip.inventory import observe, matches
from cap_usbip.protocol import (
    OP_REQ_DEVLIST,
    OP_REQ_IMPORT,
    STATUS_ERROR,
    STATUS_OK,
    USBIP_VERSION_1_1_1,
    ProtocolError,
    UsbDevice,
    pack_op_rep_devlist,
    pack_op_rep_import_error,
    pack_op_rep_import_ok,
    pack_op_req_devlist,
    pack_op_req_import,
    read_import_busid,
    read_op_common,
    read_op_rep_devlist,
    read_op_rep_import,
)

LOGGER = logging.getLogger("cap_usbip.gateway")

MAX_CTRL_REQUEST_BYTES = 16 * 1024
CTRL_IO_TIMEOUT = 10.0
UPSTREAM_CONNECT_TIMEOUT = 5.0
RELAY_CHUNK_SIZE = 65536


def validate_loopback_host(host: str) -> str:
    """Enforce loopback-only upstream address to prevent generic LAN forwarding."""
    if host == "localhost":
        return "127.0.0.1"
    try:
        addr = ipaddress.ip_address(host)
    except ValueError as exc:
        raise PolicyError(f"Upstream usbipd host must be a loopback IP, got {host!r}") from exc
    if not addr.is_loopback:
        raise PolicyError(
            f"Refusing non-loopback upstream host {host!r}: gateway only forwards to local usbipd"
        )
    return str(addr)


@dataclass
class OccupancyLease:
    busid: str
    device_id: str
    client_id: str
    display_name: str
    acquired_at: float
    acquired_at_iso: str
    session_id: str
    connected: bool = False
    computer_name: Optional[str] = None


@dataclass(eq=False)
class ActiveSession:
    session_id: str
    client_id: str
    cert_sha256: str
    kind: str  # "ctrl" | "usbip"
    busid: Optional[str] = None
    device_id: Optional[str] = None
    client_writer: Optional[asyncio.StreamWriter] = None
    upstream_writer: Optional[asyncio.StreamWriter] = None
    closed: bool = False

    def force_close(self) -> None:
        if self.closed:
            return
        self.closed = True
        for w in (self.client_writer, self.upstream_writer):
            if w is not None:
                try:
                    w.close()
                except Exception:
                    pass


def _extract_peer_identity(ssl_obj: ssl.SSLObject) -> Tuple[str, Optional[str]]:
    der = ssl_obj.getpeercert(binary_form=True)
    if not der:
        raise PermissionError("Missing peer client certificate")
    fp = hashlib.sha256(der).hexdigest()
    parsed = ssl_obj.getpeercert(binary_form=False) or {}
    cn: Optional[str] = None
    for rdn in parsed.get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                cn = value
    return fp, cn


class SecureUsbipGateway:
    """Asyncio mTLS gateway bridging authorized remote clients to local usbipd."""

    def __init__(
        self,
        *,
        listen_host: str,
        listen_port: int,
        upstream_host: str,
        upstream_port: int,
        ca_cert: Path,
        server_cert: Path,
        server_key: Path,
        policy_path: Path,
        policy_poll_interval: float = 0.5,
        allow_tls12: bool = False,
        sysfs_root: Path = Path("/sys/bus/usb/devices"),
    ) -> None:
        self.listen_host = listen_host
        self.listen_port = int(listen_port)
        self.upstream_host = validate_loopback_host(upstream_host)
        self.upstream_port = int(upstream_port)
        if not (1 <= self.upstream_port <= 65535):
            raise PolicyError(f"Invalid upstream_port: {upstream_port}")

        self.ca_cert = Path(ca_cert)
        self.server_cert = Path(server_cert)
        self.server_key = Path(server_key)
        self.policy_path = Path(policy_path)
        self.policy_poll_interval = float(policy_poll_interval)
        self.allow_tls12 = allow_tls12
        self.sysfs_root = sysfs_root

        self._policy: PolicyStore = PolicyStore.load(self.policy_path)
        self._policy_stat: Optional[Tuple[int, int]] = self._stat_policy()
        self._occupancy: Dict[str, OccupancyLease] = {}  # busid -> lease
        self._occupancy_lock = asyncio.Lock()
        self._sessions: Set[ActiveSession] = set()
        self._session_counter = 0
        self._release_challenges: Dict[str, tuple[str, str, str, str, float]] = {}
        # Display-only metadata from authenticated clients. Never an authorization condition.
        self._reported_names: Dict[str, tuple[str, float]] = {}
        self._server: Optional[asyncio.AbstractServer] = None
        self._watcher_task: Optional[asyncio.Task[None]] = None
        self._ssl_ctx = self._build_ssl_context()

    def _stat_policy(self) -> Optional[Tuple[int, int]]:
        try:
            st = self.policy_path.stat()
            return (st.st_mtime_ns, st.st_ino)
        except OSError:
            return None

    def _build_ssl_context(self) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2 if self.allow_tls12 else ssl.TLSVersion.TLSv1_3
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_cert_chain(certfile=str(self.server_cert), keyfile=str(self.server_key))
        ctx.load_verify_locations(cafile=str(self.ca_cert))
        ctx.set_alpn_protocols(list(SUPPORTED_ALPN))
        return ctx

    @property
    def bound_port(self) -> int:
        if self._server is None or not self._server.sockets:
            return self.listen_port
        return int(self._server.sockets[0].getsockname()[1])

    def reload_policy(self) -> bool:
        """Reload policy from disk and immediately terminate revoked/de-authorized sessions."""
        try:
            new_policy = PolicyStore.load(self.policy_path)
        except Exception as exc:
            LOGGER.error("Failed to reload policy %s: %s (keeping prior policy)", self.policy_path, exc)
            return False

        self._policy = new_policy
        self._policy_stat = self._stat_policy()
        self._enforce_policy_on_active_sessions()
        return True

    def _enforce_policy_on_active_sessions(self) -> None:
        for sess in list(self._sessions):
            client = self._policy.authenticate(sess.cert_sha256, sess.client_id)
            if client is None:
                LOGGER.warning("Terminating active session %s for revoked/removed client %s", sess.session_id, sess.client_id)
                sess.force_close()
                continue
            if sess.busid is not None:
                dev = self._policy.is_busid_authorized(client, sess.busid)
                if dev is None:
                    LOGGER.warning(
                        "Terminating active session %s: client %s lost authorization for busid %s",
                        sess.session_id,
                        sess.client_id,
                        sess.busid,
                    )
                    sess.force_close()

    async def _policy_watcher(self) -> None:
        while True:
            await asyncio.sleep(self.policy_poll_interval)
            cur = self._stat_policy()
            if cur is not None and cur != self._policy_stat:
                self.reload_policy()

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle_client,
            host=self.listen_host,
            port=self.listen_port,
            ssl=self._ssl_ctx,
        )
        if self.policy_poll_interval > 0:
            self._watcher_task = asyncio.create_task(self._policy_watcher())
        LOGGER.info(
            "Gateway listening on %s:%d -> local usbipd %s:%d",
            self.listen_host,
            self.bound_port,
            self.upstream_host,
            self.upstream_port,
        )

    async def stop(self) -> None:
        if self._watcher_task is not None:
            self._watcher_task.cancel()
            try:
                await self._watcher_task
            except asyncio.CancelledError:
                pass
            self._watcher_task = None

        for sess in list(self._sessions):
            sess.force_close()

        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def serve_forever(self) -> None:
        await self.start()
        assert self._server is not None
        try:
            async with self._server:
                await self._server.serve_forever()
        finally:
            await self.stop()

    def _next_session_id(self) -> str:
        self._session_counter += 1
        return f"s{self._session_counter:06d}"

    async def _fetch_upstream_devlist(self) -> Tuple[int, Optional[Dict[str, UsbDevice]]]:
        """Query local usbipd OP_REQ_DEVLIST; returns (version, {busid: UsbDevice}) or (v, None) if offline."""
        try:
            u_reader, u_writer = await asyncio.wait_for(
                asyncio.open_connection(self.upstream_host, self.upstream_port),
                timeout=UPSTREAM_CONNECT_TIMEOUT,
            )
        except OSError as exc:
            LOGGER.warning("Local usbipd unreachable at %s:%d: %s", self.upstream_host, self.upstream_port, exc)
            return USBIP_VERSION_1_1_1, None

        try:
            u_writer.write(pack_op_req_devlist(USBIP_VERSION_1_1_1))
            await u_writer.drain()
            version, status, devices = await read_op_rep_devlist(u_reader, timeout=CTRL_IO_TIMEOUT)
            if status != STATUS_OK:
                return version, {}
            return version, {d.busid: d for d in devices}
        except (ProtocolError, OSError) as exc:
            LOGGER.warning("Failed to query local usbipd devlist: %s", exc)
            return USBIP_VERSION_1_1_1, None
        finally:
            u_writer.close()
            try:
                await u_writer.wait_closed()
            except Exception:
                pass

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        from cap_usbip.keepalive import configure_keepalive
        configure_keepalive(writer.get_extra_info("socket"))
        peer = writer.get_extra_info("peername")
        ssl_obj = writer.get_extra_info("ssl_object")
        if ssl_obj is None:
            writer.close()
            return

        # Check live policy freshness before authenticating
        cur_stat = self._stat_policy()
        if cur_stat is not None and cur_stat != self._policy_stat:
            self.reload_policy()

        try:
            cert_fp, cn = _extract_peer_identity(ssl_obj)
        except Exception as exc:
            LOGGER.warning("Rejecting %s: %s", peer, exc)
            writer.close()
            return

        client = self._policy.authenticate(cert_fp, cn)
        if client is None:
            LOGGER.warning("Denied unauthorized/revoked client cn=%r fp=%s from %s", cn, cert_fp[:12], peer)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return

        alpn = ssl_obj.selected_alpn_protocol()
        if alpn == ALPN_CTRL:
            sess = ActiveSession(
                session_id=self._next_session_id(),
                client_id=client.client_id,
                cert_sha256=cert_fp,
                kind="ctrl",
                client_writer=writer,
            )
            self._sessions.add(sess)
            try:
                await self._handle_ctrl(client, reader, writer)
            finally:
                sess.force_close()
                self._sessions.discard(sess)
        elif alpn == ALPN_USBIP:
            sess = ActiveSession(
                session_id=self._next_session_id(),
                client_id=client.client_id,
                cert_sha256=cert_fp,
                kind="usbip",
                client_writer=writer,
            )
            self._sessions.add(sess)
            try:
                await self._handle_usbip(client, sess, reader, writer)
            finally:
                sess.force_close()
                self._sessions.discard(sess)
        else:
            LOGGER.warning("Rejecting client %s with invalid/missing ALPN %r", client.client_id, alpn)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def _send_ctrl_json(self, writer: asyncio.StreamWriter, payload: dict) -> None:
        raw = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        writer.write(raw)
        await writer.drain()

    async def _handle_ctrl(
        self,
        client: ClientRecord,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            line = await asyncio.wait_for(reader.readline(), timeout=CTRL_IO_TIMEOUT)
        except asyncio.TimeoutError:
            return
        if not line or len(line) > MAX_CTRL_REQUEST_BYTES:
            await self._send_ctrl_json(writer, {"ok": False, "error": "invalid_request"})
            return
        try:
            req = json.loads(line.decode("utf-8"))
        except Exception:
            await self._send_ctrl_json(writer, {"ok": False, "error": "malformed_json"})
            return
        if not isinstance(req, dict):
            await self._send_ctrl_json(writer, {"ok": False, "error": "malformed_request"})
            return

        op = req.get("op")
        reported=req.get("computer_name")
        if op in ("list","whoami") and isinstance(reported,str):
            from cap_usbip.policy import validate_computer_name
            try:
                name=validate_computer_name(reported)
                if name:
                    now=time.monotonic()
                    self._reported_names={k:v for k,v in self._reported_names.items() if now-v[1]<60}
                    self._reported_names[client.cert_sha256]=(name,now)
            except PolicyError:
                pass
        if op == "whoami":
            allowed = self._policy.authorized_devices_for(client)
            await self._send_ctrl_json(
                writer,
                {
                    "ok": True,
                    "client_id": client.client_id,
                    "display_name": client.display_name,
                    "authorized_device_count": len(allowed),
                    "computer_name": client.visible_computer_name,
                    "server_time": utc_now_iso(),
                },
            )
            return

        if op == "list":
            _, upstream_map = await self._fetch_upstream_devlist()
            allowed = self._policy.authorized_devices_for(client)
            now = time.monotonic()
            devices_out = []
            async with self._occupancy_lock:
                for dev in allowed:
                    lease = self._occupancy.get(dev.busid)
                    live = upstream_map.get(dev.busid) if upstream_map is not None else None
                    vid_pid_live = live.vid_pid if live is not None else None
                    vid_pid_mismatch = bool(
                        live is not None
                        and dev.expected_vid_pid is not None
                        and live.vid_pid != dev.expected_vid_pid
                    )
                    identity = observe(dev.busid, self.sysfs_root)
                    identity_ok = matches(identity, dev.expected_vid_pid,
                                          dev.expected_product, dev.expected_serial)
                    # Stock Linux usbipd deliberately omits already-imported devices.
                    # The authoritative gateway session is independent of DEVLIST.
                    if not identity_ok:
                        state = "identity_mismatch"
                    elif lease is not None:
                        state = "busy"
                    elif identity and identity.status == 2:
                        # old unmanaged/raw USB/IP clients have no authenticated owner
                        state = "busy_unknown"
                    elif upstream_map is None:
                        state = "upstream_unreachable"
                    elif live is None:
                        state = "not_listed" if identity or not self.sysfs_root.exists() else "offline"
                    elif vid_pid_mismatch:
                        state = "vid_pid_mismatch"
                    else:
                        state = "available"

                    devices_out.append(
                        {
                            "device_id": dev.device_id,
                            "label": dev.label,
                            "busid": dev.busid,
                            "description": dev.description,
                            "expected_vid_pid": dev.expected_vid_pid,
                            "live_vid_pid": vid_pid_live or (identity.vid_pid if identity else None),
                            "hardware_product": identity.product if identity else None,
                            "status": state,
                            "occupied_by": lease.client_id if lease else None,
                            "ownership": ("self" if lease.client_id == client.client_id else "other") if lease else None,
                            "session_state": ("connected" if lease.connected else "connecting") if lease else None,
                            "can_release": bool(identity_ok and lease and lease.connected and
                                                (lease.client_id == client.client_id or dev.allow_shared_release)),
                            "occupied_by_name": lease.display_name if lease else None,
                            "occupied_by_computer": (lease.computer_name or lease.display_name) if lease else None,
                            "occupied_since": lease.acquired_at_iso if lease else None,
                            "occupied_seconds": int(now - lease.acquired_at) if lease else 0,
                        }
                    )
            await self._send_ctrl_json(
                writer,
                {
                    "ok": True,
                    "client_id": client.client_id,
                    "display_name": client.display_name,
                    "computer_name": client.visible_computer_name,
                    "devices": devices_out,
                },
            )
            return

        if op in {"prepare_release", "confirm_release"}:
            result = await self._release_request(client, req)
            await self._send_ctrl_json(writer, result)
            return

        await self._send_ctrl_json(writer, {"ok": False, "error": "unsupported_op"})

    async def _release_request(self, client: ClientRecord, req: dict) -> dict:
        # No arbitrary process, root or busid commands. Only a gateway-owned live
        # session on a device explicitly authorized for this authenticated identity.
        device_id = req.get("device_id")
        if not isinstance(device_id, str):
            return {"ok": False, "error": "invalid_device"}
        async with self._occupancy_lock:
            current = self._policy.authenticate(client.cert_sha256, client.client_id)
            if current is None:
                return {"ok": False, "error": "denied"}
            dev = next((d for d in self._policy.authorized_devices_for(current)
                        if d.device_id == device_id), None)
            lease = self._occupancy.get(dev.busid) if dev else None
            if (not dev or not lease or not lease.connected or
                    not matches(observe(dev.busid, self.sysfs_root), dev.expected_vid_pid,
                                dev.expected_product, dev.expected_serial) or
                    (lease.client_id != client.client_id and not dev.allow_shared_release)):
                return {"ok": False, "error": "release_not_permitted"}
            now = time.monotonic()
            self._release_challenges = {
                k: v for k, v in self._release_challenges.items() if v[-1] > now
            }
            if req["op"] == "prepare_release":
                # Only one short-lived confirmation per requester/device.
                for k, v in tuple(self._release_challenges.items()):
                    if v[0] == client.cert_sha256 and v[1] == device_id:
                        del self._release_challenges[k]
                if len(self._release_challenges) >= 1024:
                    return {"ok": False, "error": "try_again"}
                token = secrets.token_urlsafe(24)
                self._release_challenges[token] = (
                    client.cert_sha256, device_id, lease.session_id, lease.client_id, now + 30
                )
                return {"ok": True, "confirmation_required": True, "token": token,
                        "device_id": device_id, "label": dev.label,
                        "occupied_by_name": lease.computer_name or lease.display_name, "expires_in": 30}
            token = req.get("token")
            if not isinstance(token, str):
                return {"ok": False, "error": "confirmation_required"}
            entry = self._release_challenges.get(token)
            if not entry or entry[:4] != (client.cert_sha256, device_id, lease.session_id, lease.client_id):
                return {"ok": False, "error": "stale_or_invalid_confirmation"}
            del self._release_challenges[token]
            session = next((s for s in self._sessions if s.kind == "usbip" and
                            s.session_id == lease.session_id and s.busid == dev.busid and not s.closed), None)
            if session is None:
                return {"ok": False, "error": "session_changed"}
            session.force_close()
            LOGGER.warning("Shared release requested actor=%s target=%s device=%s session=%s",
                           client.client_id, lease.client_id, device_id, lease.session_id)
            return {"ok": True, "status": "releasing", "device_id": device_id}

    async def _handle_usbip(
        self,
        client: ClientRecord,
        sess: ActiveSession,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            version, code, _status = await read_op_common(reader, timeout=CTRL_IO_TIMEOUT)
        except ProtocolError as exc:
            LOGGER.warning("Malformed USB/IP header from %s: %s", client.client_id, exc)
            return

        if code == OP_REQ_DEVLIST:
            await self._handle_usbip_devlist(client, version, writer)
            return

        if code == OP_REQ_IMPORT:
            try:
                busid = await read_import_busid(reader, timeout=CTRL_IO_TIMEOUT)
            except ProtocolError as exc:
                LOGGER.warning("Malformed OP_REQ_IMPORT busid from %s: %s", client.client_id, exc)
                writer.write(pack_op_rep_import_error(version=version, status=STATUS_ERROR))
                await writer.drain()
                return
            await self._handle_usbip_import(client, sess, version, busid, reader, writer)
            return

        LOGGER.warning("Rejecting unsupported USB/IP opcode 0x%04x from %s", code, client.client_id)

    async def _handle_usbip_devlist(
        self,
        client: ClientRecord,
        version: int,
        writer: asyncio.StreamWriter,
    ) -> None:
        upstream_ver, upstream_map = await self._fetch_upstream_devlist()
        if upstream_map is None:
            writer.write(pack_op_rep_devlist([], version=version, status=STATUS_ERROR))
            await writer.drain()
            return

        allowed = self._policy.authorized_devices_for(client)
        visible: list[UsbDevice] = []
        for rec in allowed:
            live = upstream_map.get(rec.busid)
            if live is None:
                continue
            if (not matches(observe(rec.busid, self.sysfs_root), rec.expected_vid_pid,
                            rec.expected_product, rec.expected_serial) or
                    (rec.expected_vid_pid is not None and live.vid_pid != rec.expected_vid_pid)):
                LOGGER.warning(
                    "Hiding device %s (%s): live vid:pid %s != expected %s",
                    rec.device_id,
                    rec.busid,
                    live.vid_pid,
                    rec.expected_vid_pid,
                )
                continue
            visible.append(live)

        writer.write(pack_op_rep_devlist(visible, version=upstream_ver, status=STATUS_OK))
        await writer.drain()

    async def _handle_usbip_import(
        self,
        client: ClientRecord,
        sess: ActiveSession,
        version: int,
        busid: str,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        dev_rec: Optional[DeviceRecord] = self._policy.is_busid_authorized(client, busid)
        if dev_rec is None:
            LOGGER.warning("Denied OP_REQ_IMPORT for unauthorized busid %s by %s", busid, client.client_id)
            writer.write(pack_op_rep_import_error(version=version, status=STATUS_ERROR))
            await writer.drain()
            return

        if not matches(observe(busid, self.sysfs_root), dev_rec.expected_vid_pid,
                       dev_rec.expected_product, dev_rec.expected_serial):
            LOGGER.warning("Physical identity mismatch for %s", dev_rec.device_id)
            writer.write(pack_op_rep_import_error(version=version, status=STATUS_ERROR))
            await writer.drain()
            return

        # Acquire exclusive occupancy lock atomically
        async with self._occupancy_lock:
            existing = self._occupancy.get(busid)
            if existing is not None:
                LOGGER.info(
                    "Device %s (%s) busy (held by %s), rejecting %s",
                    dev_rec.device_id,
                    busid,
                    existing.client_id,
                    client.client_id,
                )
                writer.write(pack_op_rep_import_error(version=version, status=STATUS_ERROR))
                await writer.drain()
                return
            lease = OccupancyLease(
                busid=busid,
                device_id=dev_rec.device_id,
                client_id=client.client_id,
                display_name=client.display_name,
                acquired_at=time.monotonic(),
                acquired_at_iso=utc_now_iso(),
                session_id=sess.session_id,
                computer_name=(self._reported_names[client.cert_sha256][0]
                    if client.cert_sha256 in self._reported_names and time.monotonic()-self._reported_names[client.cert_sha256][1]<60
                    else client.visible_computer_name),
            )
            self._occupancy[busid] = lease
            sess.busid = busid
            sess.device_id = dev_rec.device_id

        u_writer: Optional[asyncio.StreamWriter] = None
        try:
            try:
                u_reader, u_writer = await asyncio.wait_for(
                    asyncio.open_connection(self.upstream_host, self.upstream_port),
                    timeout=UPSTREAM_CONNECT_TIMEOUT,
                )
                sess.upstream_writer = u_writer
            except OSError as exc:
                LOGGER.warning("Upstream usbipd connect failed for %s: %s", busid, exc)
                writer.write(pack_op_rep_import_error(version=version, status=STATUS_ERROR))
                await writer.drain()
                return

            # Forward validated OP_REQ_IMPORT to local usbipd
            u_writer.write(pack_op_req_import(busid, version=version))
            await u_writer.drain()

            try:
                rep_ver, rep_status, live_dev = await read_op_rep_import(u_reader, timeout=CTRL_IO_TIMEOUT)
            except ProtocolError as exc:
                LOGGER.warning("Malformed OP_REP_IMPORT from local usbipd for %s: %s", busid, exc)
                writer.write(pack_op_rep_import_error(version=version, status=STATUS_ERROR))
                await writer.drain()
                return

            if rep_status != STATUS_OK or live_dev is None:
                writer.write(pack_op_rep_import_error(version=rep_ver, status=rep_status or STATUS_ERROR))
                await writer.drain()
                return

            if (not matches(observe(busid, self.sysfs_root), dev_rec.expected_vid_pid,
                            dev_rec.expected_product, dev_rec.expected_serial) or
                    (dev_rec.expected_vid_pid is not None and live_dev.vid_pid != dev_rec.expected_vid_pid)):
                LOGGER.error(
                    "VID:PID mismatch on import of %s (%s): live=%s expected=%s",
                    dev_rec.device_id,
                    busid,
                    live_dev.vid_pid,
                    dev_rec.expected_vid_pid,
                )
                writer.write(pack_op_rep_import_error(version=rep_ver, status=STATUS_ERROR))
                await writer.drain()
                return

            async with self._occupancy_lock:
                # Only expose release controls after a successful import.
                if sess.closed:
                    return
                lease.connected = True
            # Relay OP_REP_IMPORT OK and enter transparent URB stream relay
            writer.write(pack_op_rep_import_ok(live_dev, version=rep_ver))
            await writer.drain()

            LOGGER.info(
                "Session %s attached: client=%s device=%s (%s)",
                sess.session_id,
                client.client_id,
                dev_rec.device_id,
                busid,
            )
            await self._relay_bidirectional(reader, writer, u_reader, u_writer)
        finally:
            if u_writer is not None:
                u_writer.close()
                try:
                    await u_writer.wait_closed()
                except Exception:
                    pass
            async with self._occupancy_lock:
                cur = self._occupancy.get(busid)
                if cur is not None and cur.session_id == sess.session_id:
                    del self._occupancy[busid]
            LOGGER.info(
                "Session %s released: client=%s device=%s (%s)",
                sess.session_id,
                client.client_id,
                dev_rec.device_id,
                busid,
            )

    async def _relay_bidirectional(
        self,
        c_reader: asyncio.StreamReader,
        c_writer: asyncio.StreamWriter,
        u_reader: asyncio.StreamReader,
        u_writer: asyncio.StreamWriter,
    ) -> None:
        async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
            try:
                while True:
                    chunk = await src.read(RELAY_CHUNK_SIZE)
                    if not chunk:
                        break
                    dst.write(chunk)
                    await dst.drain()
            except (OSError, asyncio.CancelledError, ssl.SSLError):
                pass
            finally:
                try:
                    dst.close()
                except Exception:
                    pass

        t1 = asyncio.create_task(pipe(c_reader, u_writer))
        t2 = asyncio.create_task(pipe(u_reader, c_writer))
        done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        await asyncio.gather(*done, *pending, return_exceptions=True)


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="CAP Secure USB/IP mTLS Server Gateway")
    p.add_argument("--listen-host", default="0.0.0.0", help="External bind address (default: 0.0.0.0)")
    p.add_argument("--listen-port", type=int, default=32443, help="mTLS listen port (default: 32443)")
    p.add_argument(
        "--upstream-host",
        default="127.0.0.1",
        help="Local usbipd loopback address (default: 127.0.0.1; non-loopback rejected)",
    )
    p.add_argument("--upstream-port", type=int, default=3240, help="Local usbipd TCP port (default: 3240)")
    p.add_argument("--ca-cert", required=True, type=Path, help="Path to team CA cert (ca.crt)")
    p.add_argument("--server-cert", required=True, type=Path, help="Path to server cert (server.crt)")
    p.add_argument("--server-key", required=True, type=Path, help="Path to server private key (server.key)")
    p.add_argument("--policy", required=True, type=Path, help="Path to policy.json")
    p.add_argument("--pid-file", type=Path, default=None, help="Optional PID file for SIGHUP reloads")
    p.add_argument("--allow-tls12", action="store_true", help="Allow TLS 1.2 in addition to TLS 1.3")
    p.add_argument("--log-level", default="INFO", choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    return p


def main(argv: Optional[list[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    gw = SecureUsbipGateway(
        listen_host=args.listen_host,
        listen_port=args.listen_port,
        upstream_host=args.upstream_host,
        upstream_port=args.upstream_port,
        ca_cert=args.ca_cert,
        server_cert=args.server_cert,
        server_key=args.server_key,
        policy_path=args.policy,
        allow_tls12=args.allow_tls12,
    )

    if args.pid_file:
        args.pid_file.parent.mkdir(parents=True, exist_ok=True)
        args.pid_file.write_text(f"{os.getpid()}\n", encoding="utf-8")

    async def _run() -> None:
        loop = asyncio.get_running_loop()
        if hasattr(signal, "SIGHUP"):
            try:
                loop.add_signal_handler(signal.SIGHUP, gw.reload_policy)
            except NotImplementedError:
                pass
        await gw.serve_forever()

    try:
        asyncio.run(_run())
    except KeyboardInterrupt:
        pass
    finally:
        if args.pid_file and args.pid_file.exists():
            args.pid_file.unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

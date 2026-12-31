"""Windows/cross-platform companion CLI and scoped loopback bridge for CAP Secure USB/IP.

Design invariants:
- No automatic attachment after enrollment or listing: user must explicitly choose a device.
- Encrypted mTLS (TLS 1.3 default) with pinned team CA and server hostname verification.
- Loopback-only local bridge (127.0.0.1 / ::1) scoped to a single chosen busid so unmodified
  Microsoft-signed `usbip-win2` (`usbip.exe`) attaches cleanly without LAN exposure.
"""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import logging
import os
import re
import shutil
import ssl
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cap_usbip import ALPN_CTRL, ALPN_USBIP
from cap_usbip.protocol import (
    OP_REQ_DEVLIST,
    OP_REQ_IMPORT,
    STATUS_ERROR,
    ProtocolError,
    pack_op_rep_import_error,
    pack_op_req_devlist,
    pack_op_req_import,
    read_import_busid,
    read_op_common,
    validate_busid,
)

LOGGER = logging.getLogger("cap_usbip.client")

DEFAULT_PROFILE_DIR = Path.home() / ".cap-usbip"
RELAY_CHUNK_SIZE = 65536
CTRL_TIMEOUT = 10.0


class ClientError(RuntimeError):
    """Raised on companion configuration, enrollment, or bridge errors."""


def validate_loopback_bind(host: str) -> str:
    if host == "localhost":
        return "127.0.0.1"
    try:
        addr = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ClientError(f"Local bridge bind host must be loopback, got {host!r}") from exc
    if not addr.is_loopback:
        raise ClientError(
            f"Refusing non-loopback local bridge bind host {host!r}: bridge must stay on 127.0.0.1"
        )
    return str(addr)


@dataclass(frozen=True)
class ClientProfile:
    client_id: str
    display_name: str
    server_host: str
    server_port: int
    server_sni: str
    ca_cert_path: Path
    client_cert_path: Path
    client_key_path: Path
    computer_name: Optional[str] = None

    @classmethod
    def load(cls, profile_dir: Path) -> "ClientProfile":
        meta_path = profile_dir / "profile.json"
        if not meta_path.exists():
            raise ClientError(
                f"Not enrolled yet (missing {meta_path}). Run: cap-usbip enroll <bundle.json>"
            )
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        ca_cert = profile_dir / "ca.crt"
        cli_cert = profile_dir / "client.crt"
        cli_key = profile_dir / "client.key"
        for p in (ca_cert, cli_cert, cli_key):
            if not p.exists():
                raise ClientError(f"Missing credential file in profile: {p}")
        return cls(
            client_id=str(meta["client_id"]),
            display_name=str(meta.get("display_name") or meta["client_id"]),
            server_host=str(meta["server_host"]),
            server_port=int(meta["server_port"]),
            server_sni=str(meta.get("server_sni") or meta["server_host"]),
            ca_cert_path=ca_cert,
            client_cert_path=cli_cert,
            client_key_path=cli_key,
            computer_name=meta.get("computer_name"),
        )

    def build_ssl_context(self, alpn_protocol: str, *, allow_tls12: bool = False) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2 if allow_tls12 else ssl.TLSVersion.TLSv1_3
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.check_hostname = True
        ctx.load_verify_locations(cafile=str(self.ca_cert_path))
        ctx.load_cert_chain(certfile=str(self.client_cert_path), keyfile=str(self.client_key_path))
        ctx.set_alpn_protocols([alpn_protocol])
        return ctx


def enroll_bundle(bundle_path: Path, profile_dir: Path) -> ClientProfile:
    """Import a single enrollment bundle into profile_dir without attaching any device."""
    raw = json.loads(bundle_path.read_text(encoding="utf-8"))
    required = [
        "client_id",
        "server_host",
        "server_port",
        "ca_cert_pem",
        "client_cert_pem",
        "client_key_pem",
    ]
    missing = [k for k in required if not raw.get(k)]
    if missing:
        raise ClientError(f"Invalid enrollment bundle, missing fields: {', '.join(missing)}")

    profile_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(profile_dir, 0o700)
    except OSError:
        pass

    ca_path = profile_dir / "ca.crt"
    cert_path = profile_dir / "client.crt"
    key_path = profile_dir / "client.key"
    meta_path = profile_dir / "profile.json"

    ca_path.write_text(str(raw["ca_cert_pem"]), encoding="utf-8")
    cert_path.write_text(str(raw["client_cert_pem"]), encoding="utf-8")
    key_path.write_text(str(raw["client_key_pem"]), encoding="utf-8")
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass

    meta = {
        "schema_version": 1,
        "client_id": str(raw["client_id"]),
        "display_name": str(raw.get("display_name") or raw["client_id"]),
        "computer_name": raw.get("computer_name"),
        "server_host": str(raw["server_host"]),
        "server_port": int(raw["server_port"]),
        "server_sni": str(raw.get("server_sni") or raw["server_host"]),
    }
    meta_path.write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    try:
        os.chmod(meta_path, 0o600)
    except OSError:
        pass
    return ClientProfile.load(profile_dir)


async def ctrl_request(
    profile: ClientProfile,
    payload: Dict[str, Any],
    *,
    timeout: float = CTRL_TIMEOUT,
    allow_tls12: bool = False,
) -> Dict[str, Any]:
    """Send a single authenticated JSON request over ALPN cap-usbip-ctrl/1."""
    ssl_ctx = profile.build_ssl_context(ALPN_CTRL, allow_tls12=allow_tls12)
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(
            profile.server_host,
            profile.server_port,
            ssl=ssl_ctx,
            server_hostname=profile.server_sni,
        ),
        timeout=timeout,
    )
    try:
        writer.write((json.dumps(payload) + "\n").encode("utf-8"))
        await writer.drain()
        line = await asyncio.wait_for(reader.readline(), timeout=timeout)
        if not line:
            raise ClientError("Gateway closed control connection (client may be revoked or unauthorized)")
        resp = json.loads(line.decode("utf-8"))
        if not isinstance(resp, dict):
            raise ClientError("Malformed control response from gateway")
        return resp
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=2.0)
        except Exception:
            pass


class ScopedLoopbackBridge:
    """Loopback-only TCP bridge scoped strictly to one chosen USB/IP busid.

    The unmodified Windows `usbip.exe` (usbip-win2) connects to `127.0.0.1:<port>`,
    and this bridge validates the USB/IP header before tunneling over mTLS to the gateway.
    """

    def __init__(
        self,
        profile: ClientProfile,
        *,
        allowed_busid: str,
        bind_host: str = "127.0.0.1",
        bind_port: int = 3240,
        allow_tls12: bool = False,
    ) -> None:
        self.profile = profile
        self.allowed_busid = validate_busid(allowed_busid)
        self.bind_host = validate_loopback_bind(bind_host)
        self.bind_port = int(bind_port)
        self.allow_tls12 = allow_tls12
        self._server: Optional[asyncio.AbstractServer] = None
        self._active_writers: set[asyncio.StreamWriter] = set()

    @property
    def bound_port(self) -> int:
        if self._server is None or not self._server.sockets:
            return self.bind_port
        return int(self._server.sockets[0].getsockname()[1])

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle_local_driver,
            host=self.bind_host,
            port=self.bind_port,
        )
        LOGGER.info(
            "Scoped loopback bridge listening on %s:%d for busid=%s -> %s:%d",
            self.bind_host,
            self.bound_port,
            self.allowed_busid,
            self.profile.server_host,
            self.profile.server_port,
        )

    async def stop(self) -> None:
        for w in list(self._active_writers):
            try:
                w.close()
            except Exception:
                pass
        if self._server is not None:
            self._server.close()
            try:
                await asyncio.wait_for(self._server.wait_closed(), timeout=3.0)
            except (OSError, asyncio.TimeoutError):
                LOGGER.warning("Loopback server close timed out; listener is closed")
            self._server = None

    async def _handle_local_driver(
        self,
        local_reader: asyncio.StreamReader,
        local_writer: asyncio.StreamWriter,
    ) -> None:
        self._active_writers.add(local_writer)
        remote_writer: Optional[asyncio.StreamWriter] = None
        try:
            try:
                version, code, _status = await read_op_common(local_reader, timeout=CTRL_TIMEOUT)
            except ProtocolError as exc:
                LOGGER.warning("Local bridge rejected malformed USB/IP request: %s", exc)
                return

            if code == OP_REQ_DEVLIST:
                first_pdu = pack_op_req_devlist(version=version)
            elif code == OP_REQ_IMPORT:
                try:
                    req_busid = await read_import_busid(local_reader, timeout=CTRL_TIMEOUT)
                except ProtocolError as exc:
                    LOGGER.warning("Local bridge rejected malformed OP_REQ_IMPORT: %s", exc)
                    local_writer.write(pack_op_rep_import_error(version=version, status=STATUS_ERROR))
                    await local_writer.drain()
                    return
                if req_busid != self.allowed_busid:
                    LOGGER.warning(
                        "Local bridge blocked import of busid=%s (scoped only to %s)",
                        req_busid,
                        self.allowed_busid,
                    )
                    local_writer.write(pack_op_rep_import_error(version=version, status=STATUS_ERROR))
                    await local_writer.drain()
                    return
                first_pdu = pack_op_req_import(req_busid, version=version)
            else:
                LOGGER.warning("Local bridge rejected unsupported opcode 0x%04x", code)
                return

            ssl_ctx = self.profile.build_ssl_context(ALPN_USBIP, allow_tls12=self.allow_tls12)
            remote_reader, remote_writer = await asyncio.wait_for(
                asyncio.open_connection(
                    self.profile.server_host,
                    self.profile.server_port,
                    ssl=ssl_ctx,
                    server_hostname=self.profile.server_sni,
                ),
                timeout=CTRL_TIMEOUT,
            )
            self._active_writers.add(remote_writer)

            from cap_usbip.keepalive import configure_keepalive
            configure_keepalive(remote_writer.get_extra_info("socket"))
            remote_writer.write(first_pdu)
            await remote_writer.drain()

            await self._relay(local_reader, local_writer, remote_reader, remote_writer)
        except (OSError, ssl.SSLError, asyncio.TimeoutError) as exc:
            LOGGER.warning("Bridge mTLS tunnel error: %s", exc)
        finally:
            for w in (local_writer, remote_writer):
                if w is not None:
                    self._active_writers.discard(w)
                    try:
                        w.close()
                        await asyncio.wait_for(w.wait_closed(), timeout=2.0)
                    except Exception:
                        pass

    async def _relay(
        self,
        l_reader: asyncio.StreamReader,
        l_writer: asyncio.StreamWriter,
        r_reader: asyncio.StreamReader,
        r_writer: asyncio.StreamWriter,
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

        t1 = asyncio.create_task(pipe(l_reader, r_writer))
        t2 = asyncio.create_task(pipe(r_reader, l_writer))
        done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        await asyncio.gather(*done, *pending, return_exceptions=True)


def build_usbip_win2_attach_cmd(usbip_exe: str, busid: str, local_port: int) -> List[str]:
    """Construct the command line for unmodified Microsoft-signed usbip-win2 (`usbip.exe`)."""
    cmd = [usbip_exe]
    if local_port != 3240:
        cmd.extend(["--tcp-port", str(local_port)])
    cmd.extend(["attach", "-r", "127.0.0.1", "-b", busid])
    return cmd


def parse_vhci_ports(port_output: str) -> List[Tuple[str, str]]:
    """Parse `usbip.exe port` output into [(port_num, remote_spec), ...]."""
    ports: List[Tuple[str, str]] = []
    cur_port: Optional[str] = None
    for line in port_output.splitlines():
        m = re.match(r"^\s*Port\s+(\d+):", line, re.IGNORECASE)
        if m:
            cur_port = m.group(1)
            continue
        if cur_port is not None and "127.0.0.1" in line:
            ports.append((cur_port, line.strip()))
            cur_port = None
    return ports


def resolve_device_choice(devices: List[Dict[str, Any]], query: str) -> Dict[str, Any]:
    q = query.strip()
    exact_id = [d for d in devices if d["device_id"] == q]
    if len(exact_id) == 1:
        return exact_id[0]
    exact_label = [d for d in devices if d["label"] == q]
    if len(exact_label) == 1:
        return exact_label[0]
    exact_bus = [d for d in devices if d["busid"] == q]
    if len(exact_bus) == 1:
        return exact_bus[0]
    raise ClientError(f"No authorized device matched {query!r}. Run 'cap-usbip list' to see available devices.")


def format_device_table(devices: List[Dict[str, Any]]) -> str:
    if not devices:
        return "No authorized devices assigned to your account."
    rows = []
    headers = ("#", "DEVICE ID", "LABEL", "STATUS", "BUSID", "NOTES")
    for idx, d in enumerate(devices, start=1):
        status = d["status"]
        if status == "busy" and d.get("occupied_by"):
            holder = d.get("occupied_by_name") or d["occupied_by"]
            secs = int(d.get("occupied_seconds", 0))
            status = f"busy ({holder}, {secs}s)"
        rows.append(
            (
                str(idx),
                str(d["device_id"]),
                str(d["label"]),
                status,
                str(d["busid"]),
                str(d.get("description") or ""),
            )
        )
    widths = [max(len(headers[i]), *(len(r[i]) for r in rows)) for i in range(len(headers))]
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    lines = [fmt.format(*headers), "  ".join("-" * w for w in widths)]
    for r in rows:
        lines.append(fmt.format(*r))
    return "\n".join(lines)


async def run_attach(
    profile: ClientProfile,
    target: str,
    *,
    local_port: int = 3240,
    usbip_exe: str = "usbip.exe",
    bridge_only: bool = False,
    allow_tls12: bool = False,
) -> int:
    resp = await ctrl_request(profile, {"op": "list"}, allow_tls12=allow_tls12)
    if not resp.get("ok"):
        raise ClientError(f"Gateway rejected list request: {resp.get('error')}")
    dev = resolve_device_choice(resp.get("devices", []), target)
    status = dev["status"]
    if status == "busy":
        holder = dev.get("occupied_by_name") or dev.get("occupied_by")
        raise ClientError(
            f"Device {dev['label']} ({dev['device_id']}) is currently busy (held by {holder})."
        )
    if status != "available":
        raise ClientError(
            f"Device {dev['label']} ({dev['device_id']}) is not available (status={status})."
        )

    busid = dev["busid"]
    bridge = ScopedLoopbackBridge(
        profile,
        allowed_busid=busid,
        bind_host="127.0.0.1",
        bind_port=local_port,
        allow_tls12=allow_tls12,
    )
    await bridge.start()
    actual_port = bridge.bound_port
    attached_vhci_port: Optional[str] = None

    try:
        if bridge_only:
            print(
                f"Scoped loopback bridge active on 127.0.0.1:{actual_port} for "
                f"{dev['label']} ({dev['device_id']}, busid={busid})."
            )
            print(
                "Run unmodified usbip-win2 in another terminal:\n"
                f"  {' '.join(build_usbip_win2_attach_cmd(usbip_exe, busid, actual_port))}"
            )
            print("Press Ctrl+C to stop the bridge and release the device.")
        else:
            resolved_exe = shutil.which(usbip_exe) or usbip_exe
            cmd = build_usbip_win2_attach_cmd(resolved_exe, busid, actual_port)
            print(f"Attaching {dev['label']} ({dev['device_id']}, busid={busid}) via 127.0.0.1:{actual_port}...")
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            out_b, err_b = await proc.communicate()
            if proc.returncode != 0:
                msg = (err_b or out_b).decode("utf-8", errors="replace").strip()
                raise ClientError(f"usbip attach failed (exit {proc.returncode}): {msg}")

            # Try to detect VHCI port for clean detach on exit
            try:
                p_list = subprocess.run(
                    [resolved_exe, "port"], capture_output=True, text=True, check=False, timeout=5
                )
                for pnum, spec in parse_vhci_ports(p_list.stdout):
                    if busid in spec:
                        attached_vhci_port = pnum
                        break
            except Exception:
                pass

            print(
                f"Attached {dev['label']} ({dev['device_id']}). Keep this window open while using the device."
            )
            print("Press Ctrl+C to detach and release the device for teammates.")

        while True:
            await asyncio.sleep(1.0)
    except (KeyboardInterrupt, asyncio.CancelledError):
        print("\nDetaching and closing encrypted session...")
        return 0
    finally:
        if not bridge_only and attached_vhci_port is not None:
            resolved_exe = shutil.which(usbip_exe) or usbip_exe
            try:
                subprocess.run(
                    [resolved_exe, "detach", "-p", attached_vhci_port],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=5,
                )
            except Exception:
                pass
        await bridge.stop()


async def run_interactive(
    profile: ClientProfile,
    *,
    local_port: int = 3240,
    usbip_exe: str = "usbip.exe",
    bridge_only: bool = False,
    allow_tls12: bool = False,
) -> int:
    print(f"CAP Secure USB/IP — signed in as {profile.display_name} ({profile.client_id})")
    print(f"Gateway: {profile.server_host}:{profile.server_port} (encrypted mTLS)")
    while True:
        resp = await ctrl_request(profile, {"op": "list"}, allow_tls12=allow_tls12)
        devices = resp.get("devices", []) if resp.get("ok") else []
        print("\n" + format_device_table(devices))
        print("\nEnter device number or ID to attach, [r] refresh, [q] quit:")
        choice = input("> ").strip()
        if choice.lower() in {"q", "quit", "exit"}:
            return 0
        if choice == "" or choice.lower() in {"r", "refresh"}:
            continue
        target = choice
        if choice.isdigit():
            idx = int(choice) - 1
            if 0 <= idx < len(devices):
                target = devices[idx]["device_id"]
            else:
                print("Invalid device number.")
                continue
        try:
            await run_attach(
                profile,
                target,
                local_port=local_port,
                usbip_exe=usbip_exe,
                bridge_only=bridge_only,
                allow_tls12=allow_tls12,
            )
        except ClientError as exc:
            print(f"Error: {exc}")


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="CAP Secure USB/IP Companion CLI")
    p.add_argument(
        "--profile-dir",
        type=Path,
        default=DEFAULT_PROFILE_DIR,
        help=f"Profile directory (default: {DEFAULT_PROFILE_DIR})",
    )
    p.add_argument("--allow-tls12", action="store_true", help="Allow TLS 1.2 fallback")
    sub = p.add_subparsers(dest="command", required=True)

    p_enroll = sub.add_parser("enroll", help="Import one-time team enrollment bundle (no auto-attach)")
    p_enroll.add_argument("bundle", type=Path, help="Path to bundle-<client>.json")

    sub.add_parser("whoami", help="Verify encrypted mTLS connection and show identity")

    p_list = sub.add_parser("list", help="List authorized devices, labels, and live occupancy")
    p_list.add_argument("--json", action="store_true", dest="as_json", help="Output raw JSON")

    p_attach = sub.add_parser("attach", help="Attach a chosen device via scoped loopback bridge")
    p_attach.add_argument("target", help="Device ID, label, or busid from 'list'")
    p_attach.add_argument("--local-port", type=int, default=3240, help="Local 127.0.0.1 bridge port (default: 3240)")
    p_attach.add_argument("--usbip-exe", default="usbip.exe", help="Path to unmodified usbip-win2 usbip.exe")
    p_attach.add_argument(
        "--bridge-only",
        action="store_true",
        help="Start scoped loopback bridge without invoking usbip.exe automatically",
    )

    p_int = sub.add_parser("interactive", help="Interactive menu for choosing and attaching a device")
    p_int.add_argument("--local-port", type=int, default=3240)
    p_int.add_argument("--usbip-exe", default="usbip.exe")
    p_int.add_argument("--bridge-only", action="store_true")

    return p


def main(argv: Optional[list[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    try:
        if args.command == "enroll":
            prof = enroll_bundle(args.bundle, args.profile_dir)
            print(
                f"Enrolled successfully as {prof.display_name} ({prof.client_id}) "
                f"for gateway {prof.server_host}:{prof.server_port}."
            )
            print("No devices were attached automatically. Run 'cap-usbip list' to view authorized devices.")
            return 0

        profile = ClientProfile.load(args.profile_dir)
        if args.command == "whoami":
            resp = asyncio.run(ctrl_request(profile, {"op": "whoami"}, allow_tls12=args.allow_tls12))
            if not resp.get("ok"):
                raise ClientError(f"Gateway error: {resp.get('error')}")
            print(
                f"Authenticated as {resp['display_name']} ({resp['client_id']}) — "
                f"{resp['authorized_device_count']} authorized device(s)."
            )
            return 0

        if args.command == "list":
            resp = asyncio.run(ctrl_request(profile, {"op": "list"}, allow_tls12=args.allow_tls12))
            if not resp.get("ok"):
                raise ClientError(f"Gateway error: {resp.get('error')}")
            if args.as_json:
                print(json.dumps(resp, indent=2, ensure_ascii=False))
            else:
                print(format_device_table(resp.get("devices", [])))
            return 0

        if args.command == "attach":
            return asyncio.run(
                run_attach(
                    profile,
                    args.target,
                    local_port=args.local_port,
                    usbip_exe=args.usbip_exe,
                    bridge_only=args.bridge_only,
                    allow_tls12=args.allow_tls12,
                )
            )

        if args.command == "interactive":
            return asyncio.run(
                run_interactive(
                    profile,
                    local_port=args.local_port,
                    usbip_exe=args.usbip_exe,
                    bridge_only=args.bridge_only,
                    allow_tls12=args.allow_tls12,
                )
            )
    except (ClientError, OSError, ssl.SSLError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

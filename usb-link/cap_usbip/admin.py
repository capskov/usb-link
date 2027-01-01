"""Operator CLI for initializing PKI, managing device labels, enrolling & revoking colleagues."""

from __future__ import annotations

import argparse
import os
import signal
import sys
from pathlib import Path
from typing import Optional

from cap_usbip.pki import init_ca, issue_client_cert, issue_server_cert, write_enrollment_bundle
from cap_usbip.policy import ClientRecord, DeviceRecord, PolicyError, PolicyStore, utc_now_iso, validate_computer_name


def _maybe_sighup(pid_file: Optional[Path]) -> None:
    if not pid_file or not pid_file.exists():
        return
    try:
        pid = int(pid_file.read_text(encoding="utf-8").strip())
        if hasattr(signal, "SIGHUP"):
            os.kill(pid, signal.SIGHUP)
            print(f"Sent SIGHUP to gateway PID {pid} for immediate policy reload.")
    except Exception as exc:
        print(f"Note: could not signal gateway PID from {pid_file}: {exc}", file=sys.stderr)


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="CAP Secure USB/IP Admin CLI")
    p.add_argument("--state-dir", type=Path, required=True, help="Directory holding pki/ and policy.json")
    p.add_argument("--pid-file", type=Path, default=None, help="Optional gateway PID file to signal SIGHUP")
    sub = p.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init-pki", help="Create private team CA, server cert, and empty policy.json")
    p_init.add_argument(
        "--server-san",
        action="append",
        required=True,
        help="Server DNS name or IP for SAN (repeat for multiple)",
    )
    p_init.add_argument("--ca-cn", default="CAP-Secure-USBIP Team CA")

    p_dev = sub.add_parser("add-device", help="Register or update a USB device label mapping")
    p_dev.add_argument("--device-id", required=True, help="Stable slug (e.g. license-key-a)")
    p_dev.add_argument("--label", required=True, help="Human-friendly device label")
    p_dev.add_argument("--busid", required=True, help="Linux usbipd busid (e.g. 1-2)")
    p_dev.add_argument("--vid-pid", default=None, help="Optional expected VID:PID (e.g. 096e:0201)")
    p_dev.add_argument("--description", default="", help="Optional team notes")
    p_dev.add_argument("--product", default=None, help="Exact Linux USB product string")
    p_dev.add_argument("--serial", default=None, help="Exact unique USB serial, when available")
    p_dev.add_argument("--allow-shared-release", action="store_true",
                       help="Allow authorized coworkers on this device to confirm release")

    p_rename = sub.add_parser("rename-device", help="Update server display label only")
    p_rename.add_argument("--device-id", required=True)
    p_rename.add_argument("--label", required=True)
    p_share = sub.add_parser("set-shared-release", help="Explicitly enable or disable confirmed shared release")
    p_share.add_argument("--device-id", required=True)
    toggle = p_share.add_mutually_exclusive_group(required=True)
    toggle.add_argument("--enable", action="store_true")
    toggle.add_argument("--disable", action="store_true")
    p_enroll = sub.add_parser("enroll-client", help="Issue per-computer cert and export enrollment bundle")
    p_enroll.add_argument("--client-id", required=True, help="Unique colleague slug (e.g. alice)")
    p_enroll.add_argument("--display-name", default="", help="Human-readable colleague name")
    p_enroll.add_argument("--computer-name", default=None,
        help="Optional legacy registered name; omit for automatic display. Use a distinct certificate per recipient/computer")
    p_enroll.add_argument("--allow", action="append", default=[], help="Allowed device_id (repeatable)")
    p_enroll.add_argument("--server-host", required=True, help="Gateway address reachable by colleague")
    p_enroll.add_argument("--server-port", type=int, default=32443, help="Gateway mTLS port")
    p_enroll.add_argument("--server-sni", default="", help="TLS SNI hostname (defaults to --server-host)")
    p_enroll.add_argument("--bundle-out", type=Path, required=True, help="Output bundle JSON file")
    p_enroll.add_argument("--days", type=int, default=365, help="Client cert validity in days")

    p_grant = sub.add_parser("set-devices", help="Replace allowed device_ids for an enrolled client")
    p_grant.add_argument("--client-id", required=True)
    p_grant.add_argument("--allow", action="append", default=[], help="Allowed device_id (repeatable)")

    p_rev = sub.add_parser("revoke-client", help="Immediately revoke a colleague's certificate")
    p_rev.add_argument("--client-id", required=True)
    p_rev.add_argument("--reason", default="revoked by admin")

    sub.add_parser("show", help="Show registered devices, active clients, and revoked clients")
    return p


def main(argv: Optional[list[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    pki_dir = args.state_dir / "pki"
    policy_path = args.state_dir / "policy.json"

    try:
        if args.command == "init-pki":
            ca_cert, _ = init_ca(pki_dir, common_name=args.ca_cn)
            srv_cert, _ = issue_server_cert(pki_dir, san_hosts=args.server_san)
            if not policy_path.exists():
                PolicyStore().save(policy_path)
            print(f"Initialized CA: {ca_cert}")
            print(f"Issued server cert: {srv_cert}")
            print(f"Policy file: {policy_path}")
            return 0

        store = PolicyStore.load(policy_path)

        if args.command == "add-device":
            rec = DeviceRecord.from_dict(
                {
                    "device_id": args.device_id,
                    "label": args.label,
                    "busid": args.busid,
                    "expected_vid_pid": args.vid_pid,
                    "description": args.description,
                    "enabled": True,
                    "expected_product": args.product,
                    "expected_serial": args.serial,
                    "allow_shared_release": args.allow_shared_release,
                }
            )
            store.devices[rec.device_id] = rec
            store.save(policy_path)
            _maybe_sighup(args.pid_file)
            print(f"Registered device {rec.device_id} ({rec.label}) -> busid={rec.busid}")
            return 0

        if args.command in {"rename-device", "set-shared-release"}:
            from dataclasses import replace
            old = store.devices.get(args.device_id)
            if old is None:
                raise PolicyError(f"Unknown device_id {args.device_id!r}")
            if args.command == "rename-device":
                label = args.label.strip()
                if not label or len(label) > 100 or any(ord(c)<32 for c in label):
                    raise PolicyError("Invalid device label")
                new = replace(old, label=label)
            else:
                new = replace(old, allow_shared_release=args.enable)
            store.devices[old.device_id] = new
            store.save(policy_path)
            _maybe_sighup(args.pid_file)
            print(f"Updated device {old.device_id}")
            return 0

        if args.command == "enroll-client":
            for dev_id in args.allow:
                if dev_id not in store.devices:
                    raise PolicyError(f"Unknown device_id in --allow: {dev_id!r}")
            cli_cert, cli_key, fp = issue_client_cert(pki_dir, args.client_id, days=args.days)
            rec = ClientRecord(
                client_id=args.client_id,
                display_name=args.display_name or args.client_id,
                cert_sha256=fp,
                allowed_devices=tuple(dict.fromkeys(args.allow)),
                status="active",
                enrolled_at=utc_now_iso(),
                computer_name=validate_computer_name(args.computer_name),
            )
            store.clients[rec.client_id] = rec
            store.save(policy_path)
            write_enrollment_bundle(
                args.bundle_out,
                client_id=rec.client_id,
                display_name=rec.display_name,
                computer_name=rec.computer_name,
                server_host=args.server_host,
                server_port=args.server_port,
                server_sni=args.server_sni or args.server_host,
                ca_cert_path=pki_dir / "ca.crt",
                client_cert_path=cli_cert,
                client_key_path=cli_key,
            )
            _maybe_sighup(args.pid_file)
            print(f"Enrolled client {rec.client_id} (fp={fp[:16]}...)")
            print(f"Wrote enrollment bundle: {args.bundle_out}")
            return 0

        if args.command == "set-devices":
            cli = store.clients.get(args.client_id)
            if cli is None:
                raise PolicyError(f"Unknown client_id: {args.client_id!r}")
            for dev_id in args.allow:
                if dev_id not in store.devices:
                    raise PolicyError(f"Unknown device_id in --allow: {dev_id!r}")
            store.clients[cli.client_id] = ClientRecord(
                client_id=cli.client_id,
                display_name=cli.display_name,
                cert_sha256=cli.cert_sha256,
                allowed_devices=tuple(dict.fromkeys(args.allow)),
                status=cli.status,
                enrolled_at=cli.enrolled_at,
                revoked_at=cli.revoked_at,
                revoke_reason=cli.revoke_reason,
                computer_name=cli.computer_name,
            )
            store.save(policy_path)
            _maybe_sighup(args.pid_file)
            print(f"Updated allowed devices for {cli.client_id}: {args.allow}")
            return 0

        if args.command == "revoke-client":
            rev = store.revoke_client(args.client_id, reason=args.reason)
            store.save(policy_path)
            _maybe_sighup(args.pid_file)
            print(f"Revoked client {rev.client_id} (fp={rev.cert_sha256[:16]}...) at {rev.revoked_at}")
            return 0

        if args.command == "show":
            print("Devices:")
            for d in sorted(store.devices.values(), key=lambda x: x.device_id):
                vp = f" vid:pid={d.expected_vid_pid}" if d.expected_vid_pid else ""
                print(f"  - {d.device_id}: {d.label} (busid={d.busid}{vp}, enabled={d.enabled})")
            print("Clients:")
            for c in sorted(store.clients.values(), key=lambda x: x.client_id):
                print(
                    f"  - {c.client_id} ({c.display_name}): status={c.status} "
                    f"devices={list(c.allowed_devices)} fp={c.cert_sha256[:12]}..."
                )
            print(f"Revoked fingerprints: {len(store.revoked_fingerprints)}")
            return 0

    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

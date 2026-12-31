"""Policy, device label registry, client authorization, and revocation store.

Security defaults:
- Fail-closed: unknown clients, revoked clients, or unlisted devices are denied.
- Fingerprint pinning: client X.509 cert SHA-256 must match an active client record.
- Device-specific authorization: each client explicitly lists allowed device_ids.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Set

from cap_usbip.protocol import validate_busid

ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
VID_PID_RE = re.compile(r"^[0-9a-fA-F]{4}:[0-9a-fA-F]{4}$")
FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")


class PolicyError(ValueError):
    """Raised when policy configuration is invalid or violates security invariants."""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def validate_slug(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not ID_RE.match(value):
        raise PolicyError(f"Invalid {field_name}: {value!r}")
    return value


def validate_computer_name(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > 64 or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise PolicyError("Invalid registered computer name")
    return value.strip()

def normalize_fingerprint(fp: str) -> str:
    cleaned = fp.replace(":", "").strip().lower()
    if not FINGERPRINT_RE.match(cleaned):
        raise PolicyError(f"Invalid SHA-256 certificate fingerprint: {fp!r}")
    return cleaned


def normalize_vid_pid(vid_pid: Optional[str]) -> Optional[str]:
    if vid_pid is None or vid_pid == "":
        return None
    cleaned = vid_pid.strip().lower()
    if not VID_PID_RE.match(cleaned):
        raise PolicyError(f"Invalid expected_vid_pid (want xxxx:xxxx): {vid_pid!r}")
    return cleaned


@dataclass(frozen=True)
class DeviceRecord:
    device_id: str
    label: str
    busid: str
    description: str = ""
    expected_vid_pid: Optional[str] = None
    enabled: bool = True
    allow_shared_release: bool = False
    expected_product: Optional[str] = None
    expected_serial: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "device_id": self.device_id,
            "label": self.label,
            "busid": self.busid,
            "description": self.description,
            "expected_vid_pid": self.expected_vid_pid,
            "enabled": self.enabled,
            "allow_shared_release": self.allow_shared_release,
            "expected_product": self.expected_product,
            "expected_serial": self.expected_serial,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "DeviceRecord":
        device_id = validate_slug(data["device_id"], "device_id")
        label = str(data.get("label", "")).strip()
        if not label:
            raise PolicyError(f"Device {device_id!r} must have a non-empty label")
        busid = validate_busid(str(data["busid"]))
        expected_vid_pid = normalize_vid_pid(data.get("expected_vid_pid"))
        return cls(
            device_id=device_id,
            label=label,
            busid=busid,
            description=str(data.get("description", "")).strip(),
            expected_vid_pid=expected_vid_pid,
            enabled=bool(data.get("enabled", True)),
            allow_shared_release=data.get("allow_shared_release") is True,
            expected_product=data.get("expected_product") or None,
            expected_serial=data.get("expected_serial") or None,
        )


@dataclass(frozen=True)
class ClientRecord:
    client_id: str
    display_name: str
    cert_sha256: str
    allowed_devices: tuple[str, ...] = field(default_factory=tuple)
    status: str = "active"  # "active" | "revoked"
    enrolled_at: str = ""
    revoked_at: Optional[str] = None
    revoke_reason: Optional[str] = None
    computer_name: Optional[str] = None

    @property
    def visible_computer_name(self) -> str:
        return self.computer_name or self.display_name

    @property
    def is_active(self) -> bool:
        return self.status == "active"

    def to_dict(self) -> dict:
        return {
            "client_id": self.client_id,
            "display_name": self.display_name,
            "cert_sha256": self.cert_sha256,
            "allowed_devices": list(self.allowed_devices),
            "status": self.status,
            "enrolled_at": self.enrolled_at,
            "revoked_at": self.revoked_at,
            "revoke_reason": self.revoke_reason,
            "computer_name": self.computer_name,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "ClientRecord":
        client_id = validate_slug(data["client_id"], "client_id")
        status = str(data.get("status", "active"))
        if status not in {"active", "revoked"}:
            raise PolicyError(f"Invalid status {status!r} for client {client_id!r}")
        fp = normalize_fingerprint(str(data["cert_sha256"]))
        allowed = tuple(
            dict.fromkeys(validate_slug(d, "allowed_device") for d in data.get("allowed_devices", []))
        )
        return cls(
            client_id=client_id,
            display_name=str(data.get("display_name") or client_id).strip(),
            cert_sha256=fp,
            allowed_devices=allowed,
            status=status,
            enrolled_at=str(data.get("enrolled_at", "")),
            revoked_at=data.get("revoked_at"),
            revoke_reason=data.get("revoke_reason"),
            computer_name=validate_computer_name(data.get("computer_name")),
        )


@dataclass
class PolicyStore:
    devices: Dict[str, DeviceRecord] = field(default_factory=dict)
    clients: Dict[str, ClientRecord] = field(default_factory=dict)
    revoked_fingerprints: Set[str] = field(default_factory=set)

    def _validate_uniqueness(self) -> None:
        seen_busids: Dict[str, str] = {}
        for dev in self.devices.values():
            if dev.busid in seen_busids:
                raise PolicyError(
                    f"Duplicate busid {dev.busid!r} for devices {seen_busids[dev.busid]!r} and {dev.device_id!r}"
                )
            seen_busids[dev.busid] = dev.device_id

        seen_fps: Dict[str, str] = {}
        for cli in self.clients.values():
            if cli.cert_sha256 in seen_fps:
                raise PolicyError(
                    f"Duplicate cert_sha256 for clients {seen_fps[cli.cert_sha256]!r} and {cli.client_id!r}"
                )
            seen_fps[cli.cert_sha256] = cli.client_id

    @classmethod
    def load(cls, path: Path) -> "PolicyStore":
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise PolicyError("Policy file root must be a JSON object")
        devices: Dict[str, DeviceRecord] = {}
        for item in raw.get("devices", []):
            rec = DeviceRecord.from_dict(item)
            if rec.device_id in devices:
                raise PolicyError(f"Duplicate device_id: {rec.device_id!r}")
            devices[rec.device_id] = rec

        clients: Dict[str, ClientRecord] = {}
        for item in raw.get("clients", []):
            rec = ClientRecord.from_dict(item)
            if rec.client_id in clients:
                raise PolicyError(f"Duplicate client_id: {rec.client_id!r}")
            clients[rec.client_id] = rec

        revoked_fps = {
            normalize_fingerprint(fp) for fp in raw.get("revoked_fingerprints", [])
        }
        store = cls(devices=devices, clients=clients, revoked_fingerprints=revoked_fps)
        store._validate_uniqueness()
        return store

    def save(self, path: Path) -> None:
        self._validate_uniqueness()
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema_version": 1,
            "updated_at": utc_now_iso(),
            "devices": [d.to_dict() for d in sorted(self.devices.values(), key=lambda x: x.device_id)],
            "clients": [c.to_dict() for c in sorted(self.clients.values(), key=lambda x: x.client_id)],
            "revoked_fingerprints": sorted(self.revoked_fingerprints),
        }
        fd, tmp_name = tempfile.mkstemp(prefix=".policy.", suffix=".tmp", dir=str(path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2, ensure_ascii=False)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp_name, 0o600)
            os.replace(tmp_name, path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    def authenticate(self, cert_sha256: str, common_name: Optional[str]) -> Optional[ClientRecord]:
        """Authenticate an mTLS peer by SHA-256 fingerprint and CN; fail closed."""
        try:
            fp = normalize_fingerprint(cert_sha256)
        except PolicyError:
            return None
        if fp in self.revoked_fingerprints:
            return None
        for client in self.clients.values():
            if client.cert_sha256 == fp:
                if not client.is_active:
                    return None
                if common_name is not None and common_name != client.client_id:
                    return None
                return client
        return None

    def authorized_devices_for(self, client: ClientRecord) -> List[DeviceRecord]:
        if not client.is_active or client.cert_sha256 in self.revoked_fingerprints:
            return []
        result: List[DeviceRecord] = []
        for dev_id in client.allowed_devices:
            dev = self.devices.get(dev_id)
            if dev is not None and dev.enabled:
                result.append(dev)
        return result

    def device_by_busid(self, busid: str) -> Optional[DeviceRecord]:
        for dev in self.devices.values():
            if dev.busid == busid:
                return dev
        return None

    def is_busid_authorized(self, client: ClientRecord, busid: str) -> Optional[DeviceRecord]:
        for dev in self.authorized_devices_for(client):
            if dev.busid == busid:
                return dev
        return None

    def revoke_client(self, client_id: str, reason: str = "revoked by admin") -> ClientRecord:
        client = self.clients.get(client_id)
        if client is None:
            raise PolicyError(f"Unknown client_id: {client_id!r}")
        updated = ClientRecord(
            client_id=client.client_id,
            display_name=client.display_name,
            cert_sha256=client.cert_sha256,
            allowed_devices=client.allowed_devices,
            status="revoked",
            enrolled_at=client.enrolled_at,
            revoked_at=utc_now_iso(),
            revoke_reason=reason,
            computer_name=client.computer_name,
        )
        self.clients[client_id] = updated
        self.revoked_fingerprints.add(client.cert_sha256)
        return updated

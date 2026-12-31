"""Offline unit tests (no TCP sockets) for protocol, policy, PKI, and CLI helpers."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cap_usbip.client import ClientError, build_usbip_win2_attach_cmd, parse_vhci_ports, validate_loopback_bind
from cap_usbip.gateway import validate_loopback_host
from cap_usbip.pki import cert_fingerprint_from_file, init_ca, issue_client_cert, issue_server_cert
from cap_usbip.policy import ClientRecord, DeviceRecord, PolicyError, PolicyStore
from cap_usbip.protocol import ProtocolError, pack_op_req_import, validate_busid


class OfflineUnitTests(unittest.TestCase):
    def test_busid_validation(self) -> None:
        self.assertEqual(validate_busid("1-2"), "1-2")
        self.assertEqual(validate_busid("3-1.4.2"), "3-1.4.2")
        for bad in ("", "../1-2", "1-2;rm", "abc", "1-2\x00x", "1-" + "9" * 40):
            with self.assertRaises(ProtocolError):
                validate_busid(bad)
        self.assertEqual(len(pack_op_req_import("1-2")), 40)

    def test_loopback_enforcement(self) -> None:
        self.assertEqual(validate_loopback_host("127.0.0.1"), "127.0.0.1")
        self.assertEqual(validate_loopback_host("::1"), "::1")
        self.assertEqual(validate_loopback_host("localhost"), "127.0.0.1")
        for bad in ("0.0.0.0", "192.168.1.10", "10.0.0.5", "example.com"):
            with self.assertRaises(PolicyError):
                validate_loopback_host(bad)

        self.assertEqual(validate_loopback_bind("127.0.0.1"), "127.0.0.1")
        with self.assertRaises(ClientError):
            validate_loopback_bind("0.0.0.0")

    def test_pki_and_policy_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pki_dir = root / "pki"
            init_ca(pki_dir)
            issue_server_cert(pki_dir, san_hosts=["127.0.0.1", "usbip.example.internal"])
            crt, _key, fp = issue_client_cert(pki_dir, "alice")
            self.assertEqual(fp, cert_fingerprint_from_file(crt))

            store = PolicyStore(
                devices={
                    "dongle-a": DeviceRecord(
                        device_id="dongle-a",
                        label="Dongle A",
                        busid="1-1",
                        expected_vid_pid="096e:0201",
                    )
                },
                clients={
                    "alice": ClientRecord(
                        client_id="alice",
                        display_name="Alice",
                        cert_sha256=fp,
                        allowed_devices=("dongle-a",),
                    )
                },
            )
            policy_path = root / "policy.json"
            store.save(policy_path)
            loaded = PolicyStore.load(policy_path)
            self.assertIsNotNone(loaded.authenticate(fp, "alice"))
            self.assertIsNone(loaded.authenticate(fp, "bob"))

            loaded.revoke_client("alice", reason="test")
            self.assertIsNone(loaded.authenticate(fp, "alice"))

    def test_usbip_win2_helpers(self) -> None:
        self.assertEqual(
            build_usbip_win2_attach_cmd("usbip.exe", "1-1", 3240),
            ["usbip.exe", "attach", "-r", "127.0.0.1", "-b", "1-1"],
        )
        self.assertEqual(
            build_usbip_win2_attach_cmd("usbip.exe", "1-1", 13240),
            ["usbip.exe", "--tcp-port", "13240", "attach", "-r", "127.0.0.1", "-b", "1-1"],
        )
        sample = (
            "Imported USB devices\n"
            "====================\n"
            "Port 00: <Port in Use> at Full Speed(12Mbps)\n"
            "       usbip://127.0.0.1:3240/1-1\n"
        )
        self.assertEqual(parse_vhci_ports(sample), [("00", "usbip://127.0.0.1:3240/1-1")])


if __name__ == "__main__":
    unittest.main()

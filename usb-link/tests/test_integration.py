"""Comprehensive automated integration tests for CAP Secure USB/IP MVP.

Uses synthetic USB/IP protocol fixtures on 127.0.0.1 ephemeral ports only.
No real USB devices, no LAN/external network access, no system/admin modifications.
"""

from __future__ import annotations

import asyncio
import json
import ssl
import struct
import tempfile
import unittest
from pathlib import Path

from cap_usbip import ALPN_CTRL, ALPN_USBIP
from cap_usbip.admin import main as admin_main
from cap_usbip.client import (
    ClientError,
    ClientProfile,
    ScopedLoopbackBridge,
    build_usbip_win2_attach_cmd,
    ctrl_request,
    enroll_bundle,
    main as client_main,
)
from cap_usbip.gateway import SecureUsbipGateway
from cap_usbip.pki import init_ca, issue_client_cert, issue_server_cert, write_enrollment_bundle
from cap_usbip.policy import ClientRecord, DeviceRecord, PolicyError, PolicyStore, utc_now_iso
from cap_usbip.protocol import STATUS_ERROR, STATUS_OK, USBIP_VERSION_1_1_1
from tests.fake_usbip_client import open_import_session, request_devlist, submit_urb_and_verify_echo
from tests.fake_usbipd import SyntheticUsbipd, make_synthetic_device


class SecureUsbipIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="cap-usbip-test-")
        self.root = Path(self._tmpdir.name)
        self.state_dir = self.root / "state"
        self.pki_dir = self.state_dir / "pki"
        self.policy_path = self.state_dir / "policy.json"

        # 1. Initialize private Team CA + Server cert (for 127.0.0.1 / localhost)
        self.ca_cert, self.ca_key = init_ca(self.pki_dir)
        self.srv_cert, self.srv_key = issue_server_cert(
            self.pki_dir, san_hosts=["127.0.0.1", "localhost"]
        )

        # 2. Start synthetic usbipd with 3 devices:
        #    1-1: Demo device A (alice + bob)
        #    1-2: Demo device B (bob only)
        #    1-3: Unregistered Admin Key (nobody!)
        self.dev_a = make_synthetic_device(busid="1-1", id_vendor=0x096E, id_product=0x0201, devnum=2)
        self.dev_b = make_synthetic_device(busid="1-2", id_vendor=0x096E, id_product=0x0202, devnum=3)
        self.dev_secret = make_synthetic_device(busid="1-3", id_vendor=0x1050, id_product=0x0407, devnum=4)
        self.fake_usbipd = SyntheticUsbipd([self.dev_a, self.dev_b, self.dev_secret])
        await self.fake_usbipd.start()

        # 3. Build policy with device label registry and two enrolled colleagues (alice, bob)
        self.policy = PolicyStore(
            devices={
                "license-key-a": DeviceRecord(
                    device_id="license-key-a",
                    label="授权设备 A",
                    busid="1-1",
                    description="Cost estimation dongle A",
                    expected_vid_pid="096e:0201",
                ),
                "license-key-b": DeviceRecord(
                    device_id="license-key-b",
                    label="广联达加密狗-造价B",
                    busid="1-2",
                    description="Cost estimation dongle B",
                    expected_vid_pid="096e:0202",
                ),
            }
        )

        alice_crt, alice_key, alice_fp = issue_client_cert(self.pki_dir, "alice")
        bob_crt, bob_key, bob_fp = issue_client_cert(self.pki_dir, "bob")
        self.policy.clients["alice"] = ClientRecord(
            client_id="alice",
            display_name="Alice Chen",
            computer_name="GLD-WIN-A",
            cert_sha256=alice_fp,
            allowed_devices=("license-key-a",),
            status="active",
            enrolled_at=utc_now_iso(),
        )
        self.policy.clients["bob"] = ClientRecord(
            client_id="bob",
            display_name="Bob Li",
            computer_name="GLD-WIN-B",
            cert_sha256=bob_fp,
            allowed_devices=("license-key-a", "license-key-b"),
            status="active",
            enrolled_at=utc_now_iso(),
        )
        self.policy.save(self.policy_path)

        # 4. Start mTLS gateway on 127.0.0.1 ephemeral port
        self.gateway = SecureUsbipGateway(
            listen_host="127.0.0.1",
            listen_port=0,
            upstream_host="127.0.0.1",
            upstream_port=self.fake_usbipd.port,
            ca_cert=self.ca_cert,
            server_cert=self.srv_cert,
            server_key=self.srv_key,
            policy_path=self.policy_path,
            policy_poll_interval=0.1,
            sysfs_root=self.root / "isolated-sysfs",
        )
        await self.gateway.start()

        # 5. Export and enroll bundles for Alice and Bob (no automatic attachment!)
        alice_bundle = write_enrollment_bundle(
            self.root / "bundle-alice.json",
            client_id="alice",
            display_name="Alice Chen",
            server_host="127.0.0.1",
            server_port=self.gateway.bound_port,
            server_sni="localhost",
            ca_cert_path=self.ca_cert,
            client_cert_path=alice_crt,
            client_key_path=alice_key,
        )
        bob_bundle = write_enrollment_bundle(
            self.root / "bundle-bob.json",
            client_id="bob",
            display_name="Bob Li",
            server_host="127.0.0.1",
            server_port=self.gateway.bound_port,
            server_sni="localhost",
            ca_cert_path=self.ca_cert,
            client_cert_path=bob_crt,
            client_key_path=bob_key,
        )
        self.alice = enroll_bundle(alice_bundle, self.root / "profile-alice")
        self.bob = enroll_bundle(bob_bundle, self.root / "profile-bob")

    async def asyncTearDown(self) -> None:
        await self.gateway.stop()
        await self.fake_usbipd.stop()
        self._tmpdir.cleanup()

    async def test_happy_path_enroll_list_attach_and_urb_relay(self) -> None:
        # Enrollment alone must NEVER trigger automatic import
        self.assertEqual(self.fake_usbipd.import_requests, [])

        who = await ctrl_request(self.alice, {"op": "whoami"})
        self.assertTrue(who["ok"])
        self.assertEqual(who["client_id"], "alice")
        self.assertEqual(who["authorized_device_count"], 1)
        self.assertEqual(who["computer_name"], "GLD-WIN-A")

        listing = await ctrl_request(self.alice, {"op": "list"})
        self.assertTrue(listing["ok"])
        self.assertEqual(len(listing["devices"]), 1)
        self.assertEqual(listing["devices"][0]["device_id"], "license-key-a")
        self.assertEqual(listing["devices"][0]["label"], "授权设备 A")
        self.assertEqual(listing["devices"][0]["status"], "available")
        # Still no auto-attach after listing!
        self.assertEqual(self.fake_usbipd.import_requests, [])

        # Explicit attach via scoped loopback bridge (simulating unmodified usbip-win2)
        bridge = ScopedLoopbackBridge(self.alice, allowed_busid="1-1", bind_host="127.0.0.1", bind_port=0)
        await bridge.start()
        try:
            # 1) Devlist over loopback bridge returns ONLY authorized device 1-1
            _ver, st, devs = await request_devlist("127.0.0.1", bridge.bound_port)
            self.assertEqual(st, STATUS_OK)
            self.assertEqual([d.busid for d in devs], ["1-1"])

            # 2) Import 1-1 over loopback bridge succeeds and relays URBs intact
            status, dev, reader, writer = await open_import_session("127.0.0.1", bridge.bound_port, "1-1")
            try:
                self.assertEqual(status, STATUS_OK)
                assert dev is not None
                self.assertEqual(dev.busid, "1-1")
                self.assertEqual(dev.vid_pid, "096e:0201")

                echo1 = await submit_urb_and_verify_echo(reader, writer, seqnum=1, payload=b"hello-dongle-1")
                echo2 = await submit_urb_and_verify_echo(reader, writer, seqnum=2, payload=b"\x00\xff" * 64)
                self.assertEqual(echo1, b"hello-dongle-1")
                self.assertEqual(echo2, b"\x00\xff" * 64)
            finally:
                writer.close()
                await writer.wait_closed()
        finally:
            await bridge.stop()

    async def test_untrusted_no_cert_and_foreign_ca_rejected(self) -> None:
        # 1) Client without client cert fails mTLS handshake
        no_cert_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        no_cert_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        no_cert_ctx.load_verify_locations(cafile=str(self.ca_cert))
        no_cert_ctx.set_alpn_protocols([ALPN_CTRL])

        with self.assertRaises((ssl.SSLError, OSError, EOFError)):
            r, w = await asyncio.open_connection(
                "127.0.0.1", self.gateway.bound_port, ssl=no_cert_ctx, server_hostname="localhost"
            )
            try:
                w.write(b'{"op":"whoami"}\n')
                await w.drain()
                data = await r.readline()
                if not data:
                    raise EOFError("closed by server")
            finally:
                w.close()

        # 2) Client cert signed by a foreign/rogue CA fails mTLS handshake
        rogue_pki = self.root / "rogue-pki"
        init_ca(rogue_pki, common_name="Rogue CA")
        rogue_crt, rogue_key, _ = issue_client_cert(rogue_pki, "alice")
        rogue_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        rogue_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        rogue_ctx.load_verify_locations(cafile=str(self.ca_cert))
        rogue_ctx.load_cert_chain(certfile=str(rogue_crt), keyfile=str(rogue_key))
        rogue_ctx.set_alpn_protocols([ALPN_CTRL])

        with self.assertRaises((ssl.SSLError, OSError, EOFError)):
            r, w = await asyncio.open_connection(
                "127.0.0.1", self.gateway.bound_port, ssl=rogue_ctx, server_hostname="localhost"
            )
            try:
                w.write(b'{"op":"whoami"}\n')
                await w.drain()
                data = await r.readline()
                if not data:
                    raise EOFError("closed by server")
            finally:
                w.close()

        # 3) Cert signed by team CA but NOT registered in policy.json is rejected at app layer
        ghost_crt, ghost_key, _ = issue_client_cert(self.pki_dir, "ghost")
        ghost_bundle = write_enrollment_bundle(
            self.root / "bundle-ghost.json",
            client_id="ghost",
            display_name="Ghost",
            server_host="127.0.0.1",
            server_port=self.gateway.bound_port,
            server_sni="localhost",
            ca_cert_path=self.ca_cert,
            client_cert_path=ghost_crt,
            client_key_path=ghost_key,
        )
        ghost = enroll_bundle(ghost_bundle, self.root / "profile-ghost")
        with self.assertRaises((ClientError, ssl.SSLError, OSError)):
            await ctrl_request(ghost, {"op": "whoami"})

    async def test_revoked_client_denied_and_active_session_terminated(self) -> None:
        # Alice attaches device 1-1
        bridge = ScopedLoopbackBridge(self.alice, allowed_busid="1-1", bind_host="127.0.0.1", bind_port=0)
        await bridge.start()
        try:
            status, _dev, reader, writer = await open_import_session("127.0.0.1", bridge.bound_port, "1-1")
            self.assertEqual(status, STATUS_OK)
            echo = await submit_urb_and_verify_echo(reader, writer, seqnum=10, payload=b"before-revoke")
            self.assertEqual(echo, b"before-revoke")

            # Admin revokes Alice while her session is active
            store = PolicyStore.load(self.policy_path)
            store.revoke_client("alice", reason="offboarded")
            store.save(self.policy_path)
            self.gateway.reload_policy()

            # Active URB stream must be terminated immediately
            with self.assertRaises((asyncio.IncompleteReadError, OSError, AssertionError)):
                await submit_urb_and_verify_echo(reader, writer, seqnum=11, payload=b"after-revoke")
            writer.close()

            # New control connection from revoked Alice is rejected
            with self.assertRaises((ClientError, ssl.SSLError, OSError)):
                await ctrl_request(self.alice, {"op": "whoami"})

            # Occupancy lock must be released immediately so Bob can attach 1-1
            await asyncio.sleep(0.05)
            bob_list = await ctrl_request(self.bob, {"op": "list"})
            dev_a_info = next(d for d in bob_list["devices"] if d["device_id"] == "license-key-a")
            self.assertEqual(dev_a_info["status"], "available")

            bob_ctx = self.bob.build_ssl_context(ALPN_USBIP)
            st2, _d2, r2, w2 = await open_import_session(
                "127.0.0.1", self.gateway.bound_port, "1-1", ssl_ctx=bob_ctx, server_hostname="localhost"
            )
            try:
                self.assertEqual(st2, STATUS_OK)
            finally:
                w2.close()
                await w2.wait_closed()
        finally:
            await bridge.stop()

    async def test_unauthorized_device_hidden_and_import_denied(self) -> None:
        # Alice is only authorized for 1-1 (NOT 1-2 or unregistered 1-3)
        alice_ctx = self.alice.build_ssl_context(ALPN_USBIP)

        # 1) OP_REQ_DEVLIST hides 1-2 and 1-3
        _ver, st, devs = await request_devlist(
            "127.0.0.1", self.gateway.bound_port, ssl_ctx=alice_ctx, server_hostname="localhost"
        )
        self.assertEqual(st, STATUS_OK)
        self.assertEqual([d.busid for d in devs], ["1-1"])

        # 2) Direct OP_REQ_IMPORT for 1-2 (Bob's device) is denied and NEVER hits usbipd
        st_b, dev_b, _rb, wb = await open_import_session(
            "127.0.0.1", self.gateway.bound_port, "1-2", ssl_ctx=alice_ctx, server_hostname="localhost"
        )
        wb.close()
        self.assertEqual(st_b, STATUS_ERROR)
        self.assertIsNone(dev_b)

        # 3) Direct OP_REQ_IMPORT for 1-3 (unregistered device) is denied and NEVER hits usbipd
        st_s, dev_s, _rs, ws = await open_import_session(
            "127.0.0.1", self.gateway.bound_port, "1-3", ssl_ctx=alice_ctx, server_hostname="localhost"
        )
        ws.close()
        self.assertEqual(st_s, STATUS_ERROR)
        self.assertIsNone(dev_s)
        self.assertEqual(self.fake_usbipd.import_requests, [])

    async def test_scoped_loopback_bridge_blocks_wrong_busid(self) -> None:
        # Bob is authorized for both 1-1 and 1-2, but bridge is scoped strictly to 1-1
        bridge = ScopedLoopbackBridge(self.bob, allowed_busid="1-1", bind_host="127.0.0.1", bind_port=0)
        await bridge.start()
        try:
            st, dev, _r, w = await open_import_session("127.0.0.1", bridge.bound_port, "1-2")
            w.close()
            self.assertEqual(st, STATUS_ERROR)
            self.assertIsNone(dev)
            self.assertEqual(self.fake_usbipd.import_requests, [])
        finally:
            await bridge.stop()

    async def test_non_loopback_destination_and_bind_rejected(self) -> None:
        # Gateway must reject any non-loopback upstream (prevents generic LAN forwarding)
        with self.assertRaises(PolicyError):
            SecureUsbipGateway(
                listen_host="127.0.0.1",
                listen_port=0,
                upstream_host="192.168.1.50",
                upstream_port=3240,
                ca_cert=self.ca_cert,
                server_cert=self.srv_cert,
                server_key=self.srv_key,
                policy_path=self.policy_path,
            )

        # Client loopback bridge must reject any non-loopback bind address
        with self.assertRaises(ClientError):
            ScopedLoopbackBridge(self.alice, allowed_busid="1-1", bind_host="0.0.0.0", bind_port=0)

    async def test_vid_pid_mismatch_fail_closed(self) -> None:
        # Simulate someone plugging a different USB device into busid 1-1
        self.fake_usbipd.devices["1-1"] = make_synthetic_device(
            busid="1-1", id_vendor=0xDEAD, id_product=0xBEEF, devnum=9
        )

        listing = await ctrl_request(self.alice, {"op": "list"})
        self.assertEqual(listing["devices"][0]["status"], "vid_pid_mismatch")

        alice_ctx = self.alice.build_ssl_context(ALPN_USBIP)
        _ver, st, devs = await request_devlist(
            "127.0.0.1", self.gateway.bound_port, ssl_ctx=alice_ctx, server_hostname="localhost"
        )
        self.assertEqual(st, STATUS_OK)
        self.assertEqual(devs, [])  # hidden on mismatch!

        st_imp, dev_imp, _r, w = await open_import_session(
            "127.0.0.1", self.gateway.bound_port, "1-1", ssl_ctx=alice_ctx, server_hostname="localhost"
        )
        w.close()
        self.assertEqual(st_imp, STATUS_ERROR)
        self.assertIsNone(dev_imp)

    async def test_busy_disconnect_and_reconnect_lifecycle(self) -> None:
        alice_ctx = self.alice.build_ssl_context(ALPN_USBIP)
        bob_ctx = self.bob.build_ssl_context(ALPN_USBIP)

        # Alice imports 1-1
        st_a, _da, ra, wa = await open_import_session(
            "127.0.0.1", self.gateway.bound_port, "1-1", ssl_ctx=alice_ctx, server_hostname="localhost"
        )
        self.assertEqual(st_a, STATUS_OK)

        # Bob checks list -> sees 1-1 busy held by Alice Chen
        bob_list = await ctrl_request(self.bob, {"op": "list"})
        dev_a = next(d for d in bob_list["devices"] if d["device_id"] == "license-key-a")
        self.assertEqual(dev_a["status"], "busy")
        self.assertEqual(dev_a["occupied_by"], "alice")
        self.assertEqual(dev_a["occupied_by_computer"], "GLD-WIN-A")

        # Bob tries to import 1-1 -> rejected as busy, and Alice's stream stays intact!
        st_b, dev_b, _rb, wb = await open_import_session(
            "127.0.0.1", self.gateway.bound_port, "1-1", ssl_ctx=bob_ctx, server_hostname="localhost"
        )
        wb.close()
        self.assertEqual(st_b, STATUS_ERROR)
        self.assertIsNone(dev_b)

        echo_a = await submit_urb_and_verify_echo(ra, wa, seqnum=1, payload=b"alice-still-alive")
        self.assertEqual(echo_a, b"alice-still-alive")

        # Alice disconnects -> occupancy released -> Bob attaches cleanly!
        wa.close()
        await wa.wait_closed()
        await asyncio.sleep(0.05)

        st_b2, _db2, rb2, wb2 = await open_import_session(
            "127.0.0.1", self.gateway.bound_port, "1-1", ssl_ctx=bob_ctx, server_hostname="localhost"
        )
        try:
            self.assertEqual(st_b2, STATUS_OK)
            echo_b = await submit_urb_and_verify_echo(rb2, wb2, seqnum=2, payload=b"bob-reconnected")
            self.assertEqual(echo_b, b"bob-reconnected")
        finally:
            wb2.close()
            await wb2.wait_closed()

    async def test_admin_rename_preserves_identity_permissions_and_active_lease(self) -> None:
        from dataclasses import replace
        dev = replace(self.policy.devices["license-key-a"], allow_shared_release=True)
        self.policy.devices[dev.device_id] = dev
        self.policy.save(self.policy_path)
        self.gateway.reload_policy()
        st, _, ra, wa = await open_import_session(
            "127.0.0.1", self.gateway.bound_port, "1-1",
            ssl_ctx=self.alice.build_ssl_context(ALPN_USBIP), server_hostname="localhost")
        self.assertEqual(st, STATUS_OK)
        try:
            self.assertEqual(admin_main(["--state-dir",str(self.state_dir),"rename-device",
                "--device-id",dev.device_id,"--label","统一新标签"]),0)
            self.gateway.reload_policy()
            fresh = PolicyStore.load(self.policy_path)
            d = fresh.devices[dev.device_id]
            self.assertEqual(d.busid,dev.busid)
            self.assertEqual(d.expected_vid_pid,dev.expected_vid_pid)
            self.assertTrue(d.allow_shared_release)
            reply = await ctrl_request(self.bob,{"op":"list"})
            item=next(x for x in reply["devices"] if x["device_id"]==dev.device_id)
            self.assertEqual(item["label"],"统一新标签")
            self.assertEqual(item["occupied_by_computer"],"GLD-WIN-A")
            self.assertIn("1-1",self.fake_usbipd.active_imports)
        finally:
            wa.close()
            await wa.wait_closed()

    async def test_physical_inventory_busy_unknown_and_server_labels(self) -> None:
        from dataclasses import replace
        root = self.root / "fake-sysfs"
        self.gateway.sysfs_root = root
        path = root / "1-1"
        path.mkdir(parents=True)
        for name, value in {"idVendor":"096e", "idProduct":"0201",
                            "product":"License Key A", "usbip_status":"2"}.items():
            (path / name).write_text(value)
        dev = replace(self.policy.devices["license-key-a"], label="License Key A",
                      expected_product="License Key A", allow_shared_release=True)
        self.policy.devices[dev.device_id] = dev
        self.policy.save(self.policy_path)
        self.gateway.reload_policy()
        a = await ctrl_request(self.alice, {"op":"list"})
        b = await ctrl_request(self.bob, {"op":"list"})
        for reply in [a, b]:
            item = next(d for d in reply["devices"] if d["device_id"] == dev.device_id)
            self.assertEqual(item["label"], "License Key A")
            self.assertEqual(item["status"], "busy_unknown")
            self.assertIsNone(item["occupied_by"])
            self.assertFalse(item["can_release"])
        (path/"product").write_text("License Key C")
        a = await ctrl_request(self.alice, {"op":"list"})
        self.assertEqual(a["devices"][0]["status"], "identity_mismatch")
        ctx = self.alice.build_ssl_context(ALPN_USBIP)
        st, _, _, writer = await open_import_session(
            "127.0.0.1", self.gateway.bound_port, "1-1", ssl_ctx=ctx, server_hostname="localhost"
        )
        self.assertNotEqual(st, STATUS_OK)
        writer.close()
        await writer.wait_closed()

    async def test_confirmed_shared_release_is_device_scoped(self) -> None:
        from dataclasses import replace
        self.policy.devices["license-key-a"] = replace(
            self.policy.devices["license-key-a"], allow_shared_release=True
        )
        self.policy.save(self.policy_path)
        self.gateway.reload_policy()
        alice = self.alice.build_ssl_context(ALPN_USBIP)
        bob = self.bob.build_ssl_context(ALPN_USBIP)
        st_a, _, ra, wa = await open_import_session(
            "127.0.0.1", self.gateway.bound_port, "1-1", ssl_ctx=alice, server_hostname="localhost"
        )
        st_b, _, rb, wb = await open_import_session(
            "127.0.0.1", self.gateway.bound_port, "1-2", ssl_ctx=bob, server_hostname="localhost"
        )
        self.assertEqual((st_a, st_b), (STATUS_OK, STATUS_OK))
        try:
            listing = await ctrl_request(self.bob, {"op": "list"})
            devs = {d["device_id"]: d for d in listing["devices"]}
            self.assertEqual(devs["license-key-a"]["ownership"], "other")
            self.assertEqual(devs["license-key-b"]["ownership"], "self")
            self.assertTrue(devs["license-key-a"]["can_release"])
            req = {"op": "prepare_release", "device_id": "license-key-a"}
            plan = await ctrl_request(self.bob, req)
            self.assertTrue(plan["confirmation_required"])
            self.assertEqual(plan["occupied_by_name"], "GLD-WIN-A")
            token = plan["token"]
            wrong = await ctrl_request(self.alice, {"op": "confirm_release",
                "device_id": "license-key-a", "token": token})
            self.assertFalse(wrong["ok"])
            wrong = await ctrl_request(self.bob, {"op": "confirm_release",
                "device_id": "license-key-b", "token": token})
            self.assertFalse(wrong["ok"])
            self.assertIn("1-1", self.fake_usbipd.active_imports)
            good = await ctrl_request(self.bob, {"op": "confirm_release",
                "device_id": "license-key-a", "token": token})
            self.assertEqual(good["status"], "releasing")
            for _ in range(30):
                if "1-1" not in self.fake_usbipd.active_imports:
                    break
                await asyncio.sleep(.05)
            self.assertNotIn("1-1", self.fake_usbipd.active_imports)
            self.assertIn("1-2", self.fake_usbipd.active_imports)
            self.assertFalse((await ctrl_request(self.bob, {"op": "confirm_release",
                "device_id": "license-key-a", "token": token}))["ok"])
        finally:
            wa.close()
            wb.close()
            await asyncio.gather(wa.wait_closed(), wb.wait_closed(), return_exceptions=True)

    async def test_confirmed_own_orphan_release_is_device_scoped(self) -> None:
        alice = self.alice.build_ssl_context(ALPN_USBIP)
        bob = self.bob.build_ssl_context(ALPN_USBIP)
        sa, _, ra, wa = await open_import_session("127.0.0.1", self.gateway.bound_port, "1-1", ssl_ctx=alice, server_hostname="localhost")
        sb, _, rb, wb = await open_import_session("127.0.0.1", self.gateway.bound_port, "1-2", ssl_ctx=bob, server_hostname="localhost")
        self.assertEqual((sa,sb),(STATUS_OK,STATUS_OK))
        try:
            d=next(d for d in (await ctrl_request(self.alice, {"op":"list"}))["devices"] if d["device_id"]=="license-key-a")
            self.assertEqual(d["ownership"],"self");self.assertTrue(d["can_release"])
            plan=await ctrl_request(self.alice, {"op":"prepare_release","device_id":"license-key-a"})
            self.assertTrue(plan["ok"]);self.assertIn("1-1",self.fake_usbipd.active_imports)
            result=await ctrl_request(self.alice, {"op":"confirm_release","device_id":"license-key-a","token":plan["token"]})
            self.assertTrue(result["ok"])
            for _ in range(30):
                if "1-1" not in self.fake_usbipd.active_imports:break
                await asyncio.sleep(.05)
            self.assertNotIn("1-1",self.fake_usbipd.active_imports);self.assertIn("1-2",self.fake_usbipd.active_imports)
        finally:
            wa.close();wb.close()
            await asyncio.gather(wa.wait_closed(),wb.wait_closed(),return_exceptions=True)

    async def test_authenticated_hostname_is_display_only(self) -> None:
        from cap_usbip.desktop import Controller
        from unittest.mock import patch
        with patch("cap_usbip.desktop.socket.gethostname",return_value="ACTUAL-PC"):
            reply=await Controller("DO_NOT_RUN").query(self.alice)
        self.assertTrue(reply["ok"])
        self.assertEqual({d["device_id"] for d in reply["devices"]},{"license-key-a"})
        sa,_,_,wa=await open_import_session("127.0.0.1",self.gateway.bound_port,"1-1",ssl_ctx=self.alice.build_ssl_context(ALPN_USBIP),server_hostname="localhost")
        self.assertEqual(sa,STATUS_OK)
        try:
            dev=next(d for d in (await ctrl_request(self.bob,{"op":"list"}))["devices"] if d["device_id"]=="license-key-a")
            self.assertEqual(dev["occupied_by_computer"],"ACTUAL-PC")
            self.assertEqual(dev["occupied_by_name"],"Alice Chen")
            self.assertEqual(dev["ownership"],"other")
            await ctrl_request(self.bob,{"op":"list","computer_name":"ACTUAL-PC"})
            dev=next(d for d in (await ctrl_request(self.bob,{"op":"list"}))["devices"] if d["device_id"]=="license-key-a")
            self.assertEqual(dev["ownership"],"other")
            self.assertFalse(dev["can_release"])
        finally:
            wa.close();await wa.wait_closed()

    async def test_upstream_drop_releases_occupancy_for_reconnect(self) -> None:
        alice_ctx = self.alice.build_ssl_context(ALPN_USBIP)
        st, _d, r, w = await open_import_session(
            "127.0.0.1", self.gateway.bound_port, "1-1", ssl_ctx=alice_ctx, server_hostname="localhost"
        )
        self.assertEqual(st, STATUS_OK)

        # Simulate local usbipd dropping the socket mid-session
        self.fake_usbipd.drop_active_imports()
        eof_data = await asyncio.wait_for(r.read(16), timeout=3.0)
        self.assertEqual(eof_data, b"")
        w.close()
        await asyncio.sleep(0.05)

        # Reconnect immediately succeeds
        st2, _d2, r2, w2 = await open_import_session(
            "127.0.0.1", self.gateway.bound_port, "1-1", ssl_ctx=alice_ctx, server_hostname="localhost"
        )
        try:
            self.assertEqual(st2, STATUS_OK)
            echo = await submit_urb_and_verify_echo(r2, w2, seqnum=99, payload=b"recovered")
            self.assertEqual(echo, b"recovered")
        finally:
            w2.close()
            await w2.wait_closed()

    async def test_malformed_usbip_and_ctrl_requests_and_bad_alpn(self) -> None:
        # 1) Unknown ALPN rejected (either at TLS handshake or immediately closed by gateway)
        bad_alpn_ctx = self.alice.build_ssl_context("http/1.1")
        try:
            r_bad, w_bad = await asyncio.open_connection(
                "127.0.0.1", self.gateway.bound_port, ssl=bad_alpn_ctx, server_hostname="localhost"
            )
            try:
                w_bad.write(b'{"op":"whoami"}\n')
                await w_bad.drain()
                data_bad = await asyncio.wait_for(r_bad.read(64), timeout=3.0)
                self.assertEqual(data_bad, b"")
            finally:
                w_bad.close()
        except (ssl.SSLError, OSError):
            pass

        # 2) Malformed JSON & unsupported op on control channel
        ctrl_ctx = self.alice.build_ssl_context(ALPN_CTRL)
        r, w = await asyncio.open_connection(
            "127.0.0.1", self.gateway.bound_port, ssl=ctrl_ctx, server_hostname="localhost"
        )
        try:
            w.write(b"{not-valid-json\n")
            await w.drain()
            resp = json.loads((await r.readline()).decode("utf-8"))
            self.assertFalse(resp["ok"])
            self.assertEqual(resp["error"], "malformed_json")
        finally:
            w.close()

        resp_op = await ctrl_request(self.alice, {"op": "exec_shell"})
        self.assertFalse(resp_op["ok"])
        self.assertEqual(resp_op["error"], "unsupported_op")

        # 3) Malformed USB/IP packets: garbage, bad version, bad opcode, path-traversal busid
        usbip_ctx = self.alice.build_ssl_context(ALPN_USBIP)
        malformed_payloads = [
            b"GET / HTTP/1.1\r\n\r\n",  # HTTP smuggling attempt
            b"\x01\x11",  # truncated header
            struct.pack("!HHI", 0x9999, 0x8005, 0),  # unsupported version
            struct.pack("!HHI", USBIP_VERSION_1_1_1, 0x8888, 0),  # unknown opcode
            struct.pack("!HHI32s", USBIP_VERSION_1_1_1, 0x8003, 0, b"../etc/passwd\x00".ljust(32, b"\x00")),
        ]
        for payload in malformed_payloads:
            r, w = await asyncio.open_connection(
                "127.0.0.1", self.gateway.bound_port, ssl=usbip_ctx, server_hostname="localhost"
            )
            try:
                w.write(payload)
                await w.drain()
                if w.can_write_eof():
                    w.write_eof()
                await asyncio.wait_for(r.read(64), timeout=3.0)
            except (OSError, ssl.SSLError):
                pass
            finally:
                w.close()

        # None of those malformed requests should reach upstream usbipd or crash gateway
        self.assertEqual(self.fake_usbipd.import_requests, [])
        who = await ctrl_request(self.alice, {"op": "whoami"})
        self.assertTrue(who["ok"])

    async def test_admin_and_client_cli_helpers(self) -> None:
        cli_state = self.root / "cli-state"
        self.assertEqual(admin_main(["--state-dir", str(cli_state), "init-pki", "--server-san", "127.0.0.1"]), 0)
        self.assertEqual(
            admin_main(
                [
                    "--state-dir",
                    str(cli_state),
                    "add-device",
                    "--device-id",
                    "dongle-1",
                    "--label",
                    "Test Dongle",
                    "--busid",
                    "2-1",
                    "--vid-pid",
                    "096e:0201",
                ]
            ),
            0,
        )
        bundle = self.root / "cli-bundle.json"
        self.assertEqual(
            admin_main(
                [
                    "--state-dir",
                    str(cli_state),
                    "enroll-client",
                    "--client-id",
                    "carol",
                    "--display-name",
                    "Carol",
                    "--allow",
                    "dongle-1",
                    "--server-host",
                    "127.0.0.1",
                    "--server-port",
                    "32443",
                    "--bundle-out",
                    str(bundle),
                ]
            ),
            0,
        )
        self.assertEqual(
            client_main(["--profile-dir", str(self.root / "carol-prof"), "enroll", str(bundle)]), 0
        )
        self.assertEqual(
            admin_main(["--state-dir", str(cli_state), "revoke-client", "--client-id", "carol"]), 0
        )
        # Verify usbip-win2 command builder
        self.assertEqual(
            build_usbip_win2_attach_cmd("usbip.exe", "1-1", 3240),
            ["usbip.exe", "attach", "-r", "127.0.0.1", "-b", "1-1"],
        )
        self.assertEqual(
            build_usbip_win2_attach_cmd("usbip.exe", "1-1", 13240),
            ["usbip.exe", "--tcp-port", "13240", "attach", "-r", "127.0.0.1", "-b", "1-1"],
        )


if __name__ == "__main__":
    unittest.main()

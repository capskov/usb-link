import unittest
from cap_usbip.desktop import exact_vhci_port, device_text, action_state, status_role, connection_summary, THEMES
class DesktopModelTests(unittest.TestCase):
    def test_ownership_and_unknown(self):
        self.assertEqual(device_text({"status":"busy","ownership":"self"}),"自己使用中")
        self.assertEqual(device_text({"status":"busy","ownership":"other","occupied_by_name":"同事A"}),"同事A 使用中")
        self.assertEqual(device_text({"status":"busy_unknown"}),"已占用（旧客户端）")
    def test_registered_machine_name_preferred(self):
        d={"status":"busy","ownership":"other","occupied_by_name":"Alice",
           "occupied_by_computer":"DESKTOP-ABC"}
        self.assertEqual(device_text(d),"DESKTOP-ABC 使用中")

    def test_keepalive_enabled_without_application_inactivity_timeout(self):
        import socket
        from unittest.mock import Mock
        from cap_usbip.keepalive import configure_keepalive
        s=Mock(spec=["setsockopt"])
        configure_keepalive(s)
        s.setsockopt.assert_any_call(socket.SOL_SOCKET,socket.SO_KEEPALIVE,1)

    def test_exact_port_no_partial_or_duplicate(self):
        text="Port 01: connected\n  127.0.0.1:32501/1-1\nPort 02: connected\n  127.0.0.1:32502/1-10\n"
        self.assertEqual(exact_vhci_port(text,32501,"1-1"),"01")
        self.assertIsNone(exact_vhci_port(text,32501,"1-10"))
        self.assertIsNone(exact_vhci_port(text,32502,"1-1"))
        self.assertIsNone(exact_vhci_port(text+text,32501,"1-1"))

    def test_toolbar_actions_are_contextual_and_safe(self):
        self.assertEqual(action_state(None), {"attach":False,"detach":False,"release":False})
        self.assertTrue(action_state({"status":"available"})["attach"])
        self.assertFalse(action_state({"status":"available"}, local=True)["attach"])
        self.assertTrue(action_state({"status":"available"}, local=True)["detach"])
        own={"status":"busy","ownership":"self","can_release":True}
        self.assertFalse(action_state(own,local=True)["release"])
        self.assertTrue(action_state(own,local=True)["detach"])
        self.assertTrue(action_state(own,local=False)["release"])
        self.assertFalse(action_state(own,local=False)["detach"])
        self.assertFalse(action_state(own,local=False,pending=True)["release"])
        self.assertFalse(action_state(dict(own,can_release=False))["release"])
        other={"status":"busy","ownership":"other","can_release":True}
        self.assertTrue(action_state(other)["release"])
        self.assertFalse(action_state(other,pending=True)["release"])
        self.assertFalse(action_state({"status":"busy_unknown","can_release":True})["release"])
        self.assertFalse(action_state({"status":"stale","can_release":True})["release"])
        self.assertFalse(action_state({"status":"available"},pending=True)["attach"])

    def test_remove_profile_is_scoped(self):
        import tempfile
        from pathlib import Path
        from cap_usbip.desktop import remove_local_profile, profile_remove_blocked
        from cap_usbip.client import ClientError
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/"profiles"
            root.mkdir()
            keep=root/"valid";keep.mkdir();(keep/"profile.json").write_text("{}")
            bad=root/"mistake";bad.mkdir();(bad/"profile.json").write_text("{}")
            other=Path(tmp)/"other";other.mkdir();(other/"profile.json").write_text("{}")
            key=str(bad.resolve())
            self.assertTrue(profile_remove_blocked(key,[],{(key,"one"):object()},set(),set()))
            self.assertTrue(profile_remove_blocked(key,[(key,{"status":"busy","ownership":"self"})],{},set(),set()))
            self.assertTrue(profile_remove_blocked(key,[],{}, {key+"::one"},set()))
            self.assertTrue(profile_remove_blocked(key,[],{},set(),{key}))
            self.assertFalse(profile_remove_blocked(key,[(key,{"status":"busy","ownership":"other"})],{},set(),set()))
            with self.assertRaises(ClientError):remove_local_profile(root,str(other))
            link=root/"linked";link.symlink_to(other,target_is_directory=True)
            with self.assertRaises(ClientError):remove_local_profile(root,str(link))
            remove_local_profile(root,key)
            self.assertFalse(bad.exists());self.assertTrue(keep.exists());self.assertTrue(other.exists())

    def test_status_roles(self):
        self.assertEqual(status_role({"status":"available"}),"available")
        self.assertEqual(status_role({"status":"busy","ownership":"self"}),"self")
        self.assertEqual(status_role({"status":"busy","ownership":"other"}),"other")
        self.assertEqual(status_role({"status":"stale"}),"muted")
        self.assertEqual(status_role({"status":"busy_unknown"}),"warning")

    def test_overlay_only_reports_confirmed_own_state(self):
        health={"nas":True}
        local={("nas","senseiv")}
        busy={"device_id":"senseiv","label":"Test lock","status":"busy","ownership":"self"}
        self.assertEqual(connection_summary([("nas",busy)],health,local)[0],"本机已连接 1 个 USB 设备")
        self.assertIn("Test lock",connection_summary([("nas",busy)],health,local)[1])
        self.assertIn("其他本机窗口",connection_summary([("nas",busy)],health)[1])
        stale=dict(busy,status="stale")
        self.assertEqual(connection_summary([("nas",stale)],{"nas":False},local)[2],"warning")
        self.assertIn("已释放",connection_summary([("nas",dict(busy,status="available"))],health,local)[0])
        self.assertEqual(connection_summary([],health)[0],"本机未连接 USB 设备")
        self.assertIn("待确认",connection_summary([],{"nas":False})[0])

    def test_theme_semantic_status_contrast(self):
        def luminance(hexcolor):
            rgb=[int(hexcolor[i:i+2],16)/255 for i in (1,3,5)]
            linear=[v/12.92 if v<=0.04045 else ((v+0.055)/1.055)**2.4 for v in rgb]
            return sum(a*b for a,b in zip(linear,(0.2126,0.7152,0.0722)))
        def contrast(a,b):
            x,y=sorted((luminance(a),luminance(b)))
            return (y+.05)/(x+.05)
        for name,p in THEMES.items():
            for role in ("available","self","other","warning","danger","muted","text"):
                self.assertGreaterEqual(contrast(p[role],p["surface"]),4.5,(name,role))

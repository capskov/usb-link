import os, unittest, tempfile
from pathlib import Path
from unittest.mock import patch
os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
try:
    from PySide6.QtWidgets import QApplication
    from cap_usbip.desktop_qt import Navy, kind
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QLabel
except ImportError:
    QApplication=None

@unittest.skipUnless(QApplication is not None,"requires existing PySide6 environment")
class TestNavy(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.app=QApplication.instance() or QApplication([])
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.w=Navy(Path(self.temp.name),"DO_NOT_RUN",True,False)
        self.w.show();self.app.processEvents()
    def tearDown(self):
        self.w.exit_app();self.w.loopthread.join(timeout=2);self.temp.cleanup()
    def test_demo_rows_and_selection(self):
        self.assertEqual(self.w.table.rowCount(),5)
        self.assertEqual(self.w.table.item(1,1).text(),"USB 加密锁")
        self.w.table.selectRow(0);self.assertTrue(self.w.flags()["attach"])
        self.w.attach();self.assertTrue(self.w.flags()["detach"])
        self.w.detach();self.assertTrue(self.w.flags()["attach"])
        self.w.table.selectRow(3);self.assertTrue(self.w.flags()["release"])
        with patch.object(self.w,"ask_release",return_value=False):self.w.release()
        self.assertTrue(self.w.flags()["release"])
        with patch.object(self.w,"ask_release",return_value=True):self.w.release()
        self.assertTrue(self.w.flags()["attach"])
    def test_single_native_title_and_native_frame(self):
        self.assertEqual(self.w.windowTitle(),"USB Link · 设备共享管理 · 离线演示")
        self.assertFalse(self.w.windowFlags() & Qt.WindowType.FramelessWindowHint)
        self.assertFalse(any(label.text()=="USB Link" for label in self.w.findChildren(QLabel)))
        self.assertEqual(self.w.table.rowCount(),5)
        self.assertTrue(self.w.table.isVisible())
        self.w.showMaximized();self.app.processEvents()
        self.assertTrue(self.w.isMaximized())
        self.w.showNormal();self.app.processEvents()
        self.assertFalse(self.w.isMaximized())
    def test_orphan_own_connection_has_confirmed_release(self):
        # No live USB or server: emulate another instance with the very same cert.
        self.w.demo=False
        from types import SimpleNamespace
        from unittest.mock import AsyncMock
        key="demo";p=SimpleNamespace(client_cert_path=Path(self.temp.name)/"client.crt")
        self.w.profiles[key]=p
        d=self.w.rows["demo::s"][1];d["can_release"]=True
        self.w.table.selectRow(1);self.w.rebuild()
        self.assertTrue(self.w.release_btn.isEnabled())
        self.assertEqual(self.w.release_btn.text(),"释放残留")
        self.assertFalse(self.w.detach_btn.isEnabled())
        # When a local session is recorded, normal detach wins, not force release.
        local=(self.w.controller.profile_key(p),d["device_id"])
        self.w.controller.sessions[local]=object();self.w.update_buttons()
        self.assertTrue(self.w.detach_btn.isEnabled());self.assertFalse(self.w.release_btn.isEnabled())
        self.w.controller.sessions.clear();self.w.demo=True

    def test_remove_wrong_profile_and_keep_correct_one(self):
        from types import SimpleNamespace
        from PySide6.QtWidgets import QMessageBox
        root=Path(self.temp.name);self.w.demo=False
        p1=root/"mistake";p2=root/"correct"
        for p in (p1,p2):
            p.mkdir();(p/"profile.json").write_text("{}")
            self.w.profiles[str(p.resolve())]=SimpleNamespace(client_cert_path=p/"client.crt")
            self.w.server.addItem(p.name,str(p.resolve()))
        a=str(p1.resolve());b=str(p2.resolve());self.w.profiles.pop("demo")
        self.w.rows.clear();self.w.health.clear()
        with patch.object(QMessageBox,"question",return_value=QMessageBox.No):
            self.assertFalse(self.w.remove_profile(a));self.assertTrue(p1.exists())
        self.w.rows[a+"::x"]=(a,dict(device_id="x",status="busy",ownership="self"))
        with patch.object(QMessageBox,"warning"):
            self.assertFalse(self.w.remove_profile(a));self.assertTrue(p1.exists())
        self.w.rows.clear()
        with patch.object(QMessageBox,"question",return_value=QMessageBox.Yes):
            self.assertTrue(self.w.remove_profile(a))
        self.assertFalse(p1.exists());self.assertTrue(p2.exists())
        self.assertNotIn(a,self.w.profiles);self.assertIn(b,self.w.profiles)

    def test_driver_install_prompt_only_when_core_missing(self):
        from types import SimpleNamespace
        from PySide6.QtWidgets import QMessageBox
        self.w.demo=False
        with patch("cap_usbip.desktop_qt.sys",SimpleNamespace(platform="win32")), patch("cap_usbip.desktop_qt.resolve_driver",return_value="C:/vendor/usbip.exe"), patch.object(QMessageBox,"question") as question:
            self.assertTrue(self.w.ensure_driver());question.assert_not_called()
        with patch("cap_usbip.desktop_qt.sys",SimpleNamespace(platform="win32")), patch("cap_usbip.desktop_qt.resolve_driver",return_value=None), patch("cap_usbip.desktop_qt.bundled_installer",return_value=None), patch.object(QMessageBox,"warning") as warn:
            self.assertFalse(self.w.ensure_driver());warn.assert_called_once()
        with patch("cap_usbip.desktop_qt.sys",SimpleNamespace(platform="win32")), patch("cap_usbip.desktop_qt.resolve_driver",return_value=None), patch("cap_usbip.desktop_qt.bundled_installer",return_value=Path("synthetic.exe")), patch.object(QMessageBox,"question",return_value=QMessageBox.No), patch.object(self.w,"submit") as submit:
            self.assertFalse(self.w.ensure_driver());submit.assert_not_called()
        self.w.demo=True

    def test_stale_rejected_and_pending(self):
        self.w.table.selectRow(3);self.w.update_rows("demo",dict(ok=False,error="synthetic transport failure"))
        self.assertFalse(any(self.w.flags().values()))
        self.assertEqual(self.w.selected()[2]["status"],"stale")
    def test_close_minimizes_and_restores(self):
        self.w.close();self.app.processEvents();self.assertIsNotNone(self.w.overlay)
        self.assertTrue(self.w.overlay.isVisible())
        self.w.restore();self.app.processEvents();self.assertTrue(self.w.isVisible())

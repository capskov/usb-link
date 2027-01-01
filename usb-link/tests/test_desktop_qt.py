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
    def test_stale_rejected_and_pending(self):
        self.w.table.selectRow(3);self.w.update_rows("demo",dict(ok=False,error="synthetic transport failure"))
        self.assertFalse(any(self.w.flags().values()))
        self.assertEqual(self.w.selected()[2]["status"],"stale")
    def test_close_minimizes_and_restores(self):
        self.w.close();self.app.processEvents();self.assertIsNotNone(self.w.overlay)
        self.assertTrue(self.w.overlay.isVisible())
        self.w.restore();self.app.processEvents();self.assertTrue(self.w.isVisible())

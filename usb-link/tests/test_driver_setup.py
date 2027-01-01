import tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from cap_usbip import driver_setup as D
from cap_usbip.client import ClientError

class DriverSetupTests(unittest.TestCase):
    def test_default_vendor_path_without_path_variable(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"USBip"/"usbip.exe";p.parent.mkdir();p.touch()
            with patch.object(D.shutil,"which",return_value=None):
                self.assertEqual(D.resolve_driver(environ={"ProgramFiles":td},platform="win32"),str(p))
                self.assertIsNone(D.resolve_driver(environ={},platform="win32"))
            self.assertEqual(D.resolve_driver(str(p)),str(p))

    def test_bundle_hash_pinned_and_components_core_only(self):
        with tempfile.TemporaryDirectory() as td:
            folder=Path(td)/"Drivers";folder.mkdir()
            p=folder/D.DRIVER_FILE;p.write_bytes(b"synthetic not an installer")
            self.assertEqual(D.bundled_installer(Path(td)),p)
            with self.assertRaises(ClientError):D.verified_installer(p)
            self.assertIn("/COMPONENTS=main,client",D.INSTALL_ARGS)
            self.assertNotIn("gui"," ".join(D.INSTALL_ARGS))
            self.assertIn("/NORESTART",D.INSTALL_ARGS)

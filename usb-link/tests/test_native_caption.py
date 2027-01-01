import unittest
from unittest.mock import patch

from cap_usbip import native_caption as nc


class TestNativeCaption(unittest.TestCase):
    def test_colorref_uses_bgr_order(self):
        self.assertEqual(nc.colorref("#1e293b"), 0x003B291E)
        self.assertEqual(nc.colorref("#f8fafc"), 0x00FCFAF8)

    @patch.object(nc, "_supported", return_value=False)
    @patch.object(nc, "_set_color")
    def test_unsupported_platform_keeps_system_frame(self, setter, _supported):
        self.assertFalse(nc.apply_native_caption(7, "#1e293b", "#f8fafc"))
        setter.assert_not_called()

    @patch.object(nc, "_supported", return_value=True)
    @patch.object(nc, "_high_contrast", return_value=False)
    @patch.object(nc, "_set_color", return_value=True)
    def test_native_palette_pair(self, setter, *_):
        self.assertTrue(nc.apply_native_caption(7, "#1e293b", "#f8fafc"))
        self.assertEqual([c.args for c in setter.call_args_list],
                         [(7, 35, 0x003B291E), (7, 36, 0x00FCFAF8)])

    @patch.object(nc, "_supported", return_value=True)
    @patch.object(nc, "_set_color", return_value=True)
    def test_high_contrast_or_unknown_restores_system_colors(self, setter, _supported):
        for high in (True, None):
            with self.subTest(high=high), patch.object(nc, "_high_contrast", return_value=high):
                setter.reset_mock()
                self.assertFalse(nc.apply_native_caption(7, "#1e293b", "#f8fafc"))
                self.assertEqual([c.args for c in setter.call_args_list],
                                 [(7, 35, 0xFFFFFFFF), (7, 36, 0xFFFFFFFF)])

    @patch.object(nc, "_supported", return_value=True)
    @patch.object(nc, "_high_contrast", return_value=False)
    @patch.object(nc, "_set_color", side_effect=[True, False, True, True])
    def test_partial_color_failure_rolls_back_both(self, setter, *_):
        self.assertFalse(nc.apply_native_caption(7, "#1e293b", "#f8fafc"))
        self.assertEqual([c.args for c in setter.call_args_list][-2:],
                         [(7, 35, 0xFFFFFFFF), (7, 36, 0xFFFFFFFF)])

    @patch.object(nc, "_supported", return_value=True)
    @patch.object(nc, "_high_contrast", return_value=False)
    @patch.object(nc, "_set_color", side_effect=OSError("unsupported DWM"))
    def test_missing_or_failing_api_is_nonfatal(self, setter, *_):
        self.assertFalse(nc.apply_native_caption(7, "#1e293b", "#f8fafc"))

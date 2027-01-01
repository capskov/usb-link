"""Optional Windows 11 native caption palette; never replace the system frame.

See Microsoft DWMWINDOWATTRIBUTE and SystemParametersInfoW documentation.
Only per-window DWM colors are changed; no system theme or window styles are set.
"""
from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes

DWMWA_CAPTION_COLOR = 35
DWMWA_TEXT_COLOR = 36
DWMWA_COLOR_DEFAULT = 0xFFFFFFFF
SPI_GETHIGHCONTRAST = 0x0042
HCF_HIGHCONTRASTON = 0x00000001


def colorref(value: str) -> int:
    """Convert #RRGGBB to Win32 COLORREF (0x00BBGGRR)."""
    r, g, b = bytes.fromhex(value.removeprefix("#"))
    return r | (g << 8) | (b << 16)


def _supported() -> bool:
    return sys.platform == "win32" and sys.getwindowsversion().build >= 22000


def _high_contrast() -> bool | None:
    class HIGHCONTRAST(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.UINT), ("dwFlags", wintypes.DWORD),
                    ("lpszDefaultScheme", ctypes.c_void_p)]

    settings = HIGHCONTRAST()
    settings.cbSize = ctypes.sizeof(settings)
    query = ctypes.WinDLL("user32").SystemParametersInfoW
    query.argtypes = (wintypes.UINT, wintypes.UINT, ctypes.c_void_p, wintypes.UINT)
    query.restype = wintypes.BOOL
    if not query(SPI_GETHIGHCONTRAST, settings.cbSize, ctypes.byref(settings), 0):
        return None
    return bool(settings.dwFlags & HCF_HIGHCONTRASTON)


def _set_color(hwnd: int, attribute: int, color: int) -> bool:
    setter = ctypes.WinDLL("dwmapi").DwmSetWindowAttribute
    setter.argtypes = (wintypes.HWND, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD)
    setter.restype = ctypes.c_long
    value = ctypes.c_uint32(color)
    return setter(hwnd, attribute, ctypes.byref(value), ctypes.sizeof(value)) == 0


def _reset_colors(hwnd: int) -> None:
    # Reset both even if one call reports an unsupported attribute.
    for attribute in (DWMWA_CAPTION_COLOR, DWMWA_TEXT_COLOR):
        try:
            _set_color(hwnd, attribute, DWMWA_COLOR_DEFAULT)
        except (AttributeError, OSError):
            pass


def apply_native_caption(hwnd: int, background: str, foreground: str) -> bool:
    """Apply the matching color pair; fall back to normal system chrome on failure.

    Win10 and non-Windows retain their system-provided native chrome. Windows'
    high-contrast mode takes priority, including when turned on after launch.
    """
    if not hwnd or not _supported():
        return False
    try:
        if _high_contrast() is not False:
            _reset_colors(hwnd)
            return False
        if (_set_color(hwnd, DWMWA_CAPTION_COLOR, colorref(background))
                and _set_color(hwnd, DWMWA_TEXT_COLOR, colorref(foreground))):
            return True
    except (AttributeError, OSError, ValueError):
        pass
    # Avoid leaving one half of a mismatched contrast pair active.
    _reset_colors(hwnd)
    return False

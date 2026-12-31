"""CAP Secure USB/IP: Scoped mTLS USB/IP gateway and companion loopback bridge."""

__version__ = "0.1.0"

ALPN_CTRL = "cap-usbip-ctrl/1"
ALPN_USBIP = "cap-usbip-usbip/1"
SUPPORTED_ALPN = (ALPN_CTRL, ALPN_USBIP)

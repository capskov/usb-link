"""Shorten dead connection detection without touching USB traffic or dropping healthy idle locks."""
import logging
import socket
LOGGER = logging.getLogger(__name__)

def configure_keepalive(sock) -> None:
    if sock is None:
        return
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    except (OSError, AttributeError):
        return
    # Linux/Windows support TCP_KEEPIDLE; macOS uses TCP_KEEPALIVE.
    idle = getattr(socket, "TCP_KEEPIDLE", getattr(socket, "TCP_KEEPALIVE", None))
    for opt, val in [(idle, 30), (getattr(socket,"TCP_KEEPINTVL",None),10),
                     (getattr(socket,"TCP_KEEPCNT",None),3)]:
        if opt is not None:
            try: sock.setsockopt(socket.IPPROTO_TCP,opt,val)
            except (OSError,AttributeError): LOGGER.debug("Keepalive tuning option unavailable")
    # Python socket wrappers may not expose ioctl; skip instead of fabricating a guarantee.
    if hasattr(sock,"ioctl") and hasattr(socket,"SIO_KEEPALIVE_VALS"):
        try: sock.ioctl(socket.SIO_KEEPALIVE_VALS,(1,30000,10000))
        except OSError: LOGGER.debug("Windows keepalive timing unavailable")

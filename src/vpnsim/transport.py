"""The underlay transport: UDP between client and gateway.

UDP is the right default for a tunnel. Running TCP inside TCP produces competing
retransmission timers -- "TCP meltdown" -- where the outer stream re-sends
segments the inner stream is already re-sending, and throughput collapses under
loss instead of degrading. The proposal's TCP transport mode is a stretch goal
precisely so that effect can be measured rather than assumed; this interface is
the seam it would slot into.
"""

from __future__ import annotations

import logging
import socket

log = logging.getLogger(__name__)

Endpoint = tuple[str, int]


class UdpTransport:
    """A bound UDP socket carrying encapsulated packets.

    The gateway does not know its peer's endpoint ahead of time -- it learns it
    from whichever address a valid handshake arrives from, exactly as WireGuard
    does. That is also what makes peer roaming possible in principle, though
    roaming itself is out of scope here.
    """

    def __init__(self, host: str = "0.0.0.0", port: int = 51820) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

        # A tunnel is bursty by nature: a batch of inner packets can arrive
        # faster than the daemon drains them. Generous socket buffers absorb
        # that instead of dropping silently in the kernel, where no counter of
        # ours would ever see it.
        for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
            try:
                self._sock.setsockopt(socket.SOL_SOCKET, opt, 1 << 21)
            except OSError:  # pragma: no cover - platform dependent
                pass

        self._sock.bind((host, port))
        self.local_endpoint: Endpoint = self._sock.getsockname()
        log.info("udp transport bound to %s:%d", *self.local_endpoint)

    def fileno(self) -> int:
        return self._sock.fileno()

    def recv(self, bufsize: int = 65535) -> tuple[bytes, Endpoint]:
        return self._sock.recvfrom(bufsize)

    def send(self, data: bytes, endpoint: Endpoint) -> int:
        return self._sock.sendto(data, endpoint)

    def set_nonblocking(self, enabled: bool = True) -> None:
        self._sock.setblocking(not enabled)

    def close(self) -> None:
        self._sock.close()

    def __enter__(self) -> UdpTransport:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

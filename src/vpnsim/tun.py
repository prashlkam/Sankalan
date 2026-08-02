"""TUN device access and the packet-IO abstraction the data plane is built on.

`TunDevice` talks to /dev/net/tun directly through `ioctl(TUNSETIFF)` rather than
via a third-party binding. That is a deliberate choice: it removes a dependency,
and the ioctl is the interesting part of the exercise -- hiding it behind a
library would hide the thing this project exists to demonstrate.

`PacketIO` is the seam that makes the project testable. The data plane only ever
sees this interface, so the entire tunnel -- handshake, encryption, replay
window, flow accounting -- can be exercised through `SocketPairIO` in an ordinary
pytest run with no root, no TUN device, and no containers. Only the e2e layer
needs the real thing.
"""

from __future__ import annotations

import fcntl
import os
import socket
import struct
from typing import Protocol, runtime_checkable

# <linux/if_tun.h>
TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_TAP = 0x0002
IFF_NO_PI = 0x1000  # No 4-byte protocol-info prefix: give us bare IP packets.

# struct ifreq on x86_64: 16-byte name + a 24-byte union. We only need the
# leading flags field of that union, so the tail is zero padding.
_IFREQ = struct.Struct("16sH22s")

IFNAMSIZ = 16


@runtime_checkable
class PacketIO(Protocol):
    """A bidirectional source/sink of whole IP packets.

    Implementations are always packet-oriented, never stream-oriented: one
    `read_packet` returns exactly one packet, with no framing required.
    """

    def fileno(self) -> int:
        """Return a descriptor registrable with `selectors`."""
        ...

    def read_packet(self) -> bytes:
        """Read exactly one packet. May block unless the fd is non-blocking."""
        ...

    def write_packet(self, packet: bytes) -> int:
        """Write exactly one packet; returns bytes written."""
        ...

    def close(self) -> None: ...


class TunDeviceError(OSError):
    """Raised when a TUN device cannot be created or configured."""


class TunDevice:
    """A TUN interface: layer-3, no Ethernet framing, no packet-info prefix.

    The interface exists only as long as this object holds the descriptor open.
    Closing it removes the interface, which is exactly the cleanup semantics we
    want -- a crashed daemon does not leave a half-configured device behind.
    """

    def __init__(self, name: str = "tun0", mtu: int = 1420) -> None:
        self.requested_name = name
        self.mtu = mtu
        self._closed = False

        try:
            self._fd = os.open("/dev/net/tun", os.O_RDWR)
        except FileNotFoundError as exc:
            raise TunDeviceError(
                "/dev/net/tun is missing. The container needs "
                "cap_add: [NET_ADMIN] and devices: ['/dev/net/tun:/dev/net/tun']."
            ) from exc
        except PermissionError as exc:
            raise TunDeviceError(
                "permission denied opening /dev/net/tun -- CAP_NET_ADMIN is required."
            ) from exc

        try:
            ifr = _IFREQ.pack(name.encode()[: IFNAMSIZ - 1], IFF_TUN | IFF_NO_PI, b"")
            result = fcntl.ioctl(self._fd, TUNSETIFF, ifr)
        except OSError as exc:
            os.close(self._fd)
            raise TunDeviceError(f"TUNSETIFF failed for {name!r}: {exc}") from exc

        # The kernel writes back the name it actually assigned, which may differ
        # from the request (e.g. when the caller passes a "tun%d" template).
        self.name = result[:IFNAMSIZ].rstrip(b"\x00").decode()

        # Read buffer must exceed the MTU: the kernel hands over the whole
        # packet, and a short read would silently truncate it.
        self._bufsize = mtu + 512

    def fileno(self) -> int:
        return self._fd

    def read_packet(self) -> bytes:
        return os.read(self._fd, self._bufsize)

    def write_packet(self, packet: bytes) -> int:
        return os.write(self._fd, packet)

    def set_nonblocking(self, enabled: bool = True) -> None:
        flags = fcntl.fcntl(self._fd, fcntl.F_GETFL)
        flags = flags | os.O_NONBLOCK if enabled else flags & ~os.O_NONBLOCK
        fcntl.fcntl(self._fd, fcntl.F_SETFL, flags)

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            os.close(self._fd)

    def __enter__(self) -> TunDevice:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"<TunDevice {self.name} mtu={self.mtu} fd={self._fd}>"


class SocketPairIO:
    """In-process stand-in for a TUN device, backed by a datagram socketpair.

    Datagram semantics -- not stream -- are the point: like a real TUN device,
    each write is delivered as exactly one read, so tests exercise the same
    packet-at-a-time behaviour the data plane relies on.

    `local` is the daemon's end; `peer` is the test's end for injecting packets
    and observing what the daemon emits.
    """

    def __init__(self, mtu: int = 1420) -> None:
        self.mtu = mtu
        self._local, self.peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        self._bufsize = mtu + 512
        self._closed = False
        self.name = "tuntest0"

    def fileno(self) -> int:
        return self._local.fileno()

    def read_packet(self) -> bytes:
        return self._local.recv(self._bufsize)

    def write_packet(self, packet: bytes) -> int:
        return self._local.send(packet)

    # --- test-side helpers ---

    def inject(self, packet: bytes) -> None:
        """Push a packet in as though the kernel had routed it at the device."""
        self.peer.send(packet)

    def collect(self, timeout: float = 1.0) -> bytes:
        """Read a packet the daemon wrote out to the device."""
        self.peer.settimeout(timeout)
        return self.peer.recv(self._bufsize)

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._local.close()
            self.peer.close()

    def __enter__(self) -> SocketPairIO:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

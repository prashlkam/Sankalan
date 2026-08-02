"""The data-plane event loop.

Single-threaded, `selectors`-based, over exactly two descriptors: the TUN device
and the UDP socket. That choice is deliberate. A thread-per-direction design
would need locking around the session table and the replay window, and under
Python's GIL it would buy no parallelism to pay for that complexity. One loop
also makes packet ordering trivially correct, which matters for a replay window.

Cryptography does not appear here. The loop moves packets between the TUN device
and the transport through a `Codec`, and the codec decides what happens in
between -- passthrough in Phase 2, Noise_IK in Phases 3-4. Keeping that boundary
means the plumbing gets validated before crypto can obscure a plumbing bug, and
the same loop serves both.
"""

from __future__ import annotations

import logging
import selectors
import signal
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Protocol

from .transport import Endpoint, UdpTransport
from .tun import PacketIO
from .wire import WireFormatError

log = logging.getLogger(__name__)

# How often the loop wakes with no traffic, to service timers (handshake retry,
# keepalive, rekey, flow-log flush). 250ms is well below the shortest interval
# any of those use, and costs nothing when idle.
TICK_INTERVAL = 0.25


class Codec(Protocol):
    """Transforms packets between the TUN device and the wire.

    Every method returns an iterable rather than a single item because one input
    can legitimately produce zero or several outputs: a packet arriving before a
    session exists produces nothing (and triggers a handshake), while a single
    timer tick can produce both a keepalive and a probe.
    """

    def outbound(self, packet: bytes) -> Iterable[tuple[bytes, Endpoint]]:
        """TUN -> wire. Yields datagrams to transmit."""
        ...

    def inbound(self, datagram: bytes, src: Endpoint) -> Iterable[bytes]:
        """Wire -> TUN. Yields inner packets to write to the device."""
        ...

    def tick(self, now: float) -> Iterable[tuple[bytes, Endpoint]]:
        """Timer-driven output: handshake initiation, keepalive, probes."""
        ...


@dataclass
class DataPathStats:
    """In-process counters, mirrored into Prometheus in Phase 7.

    Kept separate from the metrics registry so the loop stays testable without
    standing up an exporter.
    """

    tun_reads: int = 0
    tun_writes: int = 0
    wire_sent: int = 0
    wire_received: int = 0
    plain_bytes_out: int = 0
    plain_bytes_in: int = 0
    wire_bytes_out: int = 0
    wire_bytes_in: int = 0
    drops: dict[str, int] = field(default_factory=dict)

    def drop(self, reason: str) -> None:
        self.drops[reason] = self.drops.get(reason, 0) + 1

    def summary(self) -> str:
        drops = ", ".join(f"{k}={v}" for k, v in sorted(self.drops.items())) or "none"
        return (
            f"tun r/w={self.tun_reads}/{self.tun_writes} "
            f"wire tx/rx={self.wire_sent}/{self.wire_received} "
            f"plain out/in={self.plain_bytes_out}/{self.plain_bytes_in}B "
            f"wire out/in={self.wire_bytes_out}/{self.wire_bytes_in}B "
            f"drops: {drops}"
        )


class DataPath:
    """Runs the tunnel until stopped."""

    def __init__(
        self,
        tun: PacketIO,
        transport: UdpTransport,
        codec: Codec,
        *,
        on_tick: object = None,
    ) -> None:
        self.tun = tun
        self.transport = transport
        self.codec = codec
        self.stats = DataPathStats()
        self._on_tick = on_tick
        self._running = False

        self._selector = selectors.DefaultSelector()
        self._selector.register(tun.fileno(), selectors.EVENT_READ, self._handle_tun)
        self._selector.register(transport.fileno(), selectors.EVENT_READ, self._handle_wire)

    # --- event handlers ---

    def _handle_tun(self) -> None:
        """A packet was routed at our TUN device and is ready to be tunnelled."""
        try:
            packet = self.tun.read_packet()
        except OSError as exc:
            log.warning("tun read failed: %s", exc)
            self.stats.drop("tun_read_error")
            return

        if not packet:
            return

        self.stats.tun_reads += 1
        self.stats.plain_bytes_out += len(packet)

        try:
            datagrams = list(self.codec.outbound(packet))
        except WireFormatError as exc:
            log.debug("outbound encode rejected a packet: %s", exc)
            self.stats.drop("encode_error")
            return

        for datagram, endpoint in datagrams:
            self._transmit(datagram, endpoint)

    def _handle_wire(self) -> None:
        """A datagram arrived from the peer."""
        try:
            datagram, src = self.transport.recv()
        except OSError as exc:
            log.warning("udp recv failed: %s", exc)
            self.stats.drop("wire_read_error")
            return

        self.stats.wire_received += 1
        self.stats.wire_bytes_in += len(datagram)

        try:
            packets = list(self.codec.inbound(datagram, src))
        except WireFormatError as exc:
            # Malformed input is expected in the wild and must never be fatal;
            # Phase 9 fuzzes exactly this path.
            log.debug("dropping malformed datagram from %s: %s", src, exc)
            self.stats.drop("malformed")
            return

        for packet in packets:
            try:
                self.tun.write_packet(packet)
            except OSError as exc:
                log.warning("tun write failed: %s", exc)
                self.stats.drop("tun_write_error")
                continue
            self.stats.tun_writes += 1
            self.stats.plain_bytes_in += len(packet)

    def _transmit(self, datagram: bytes, endpoint: Endpoint) -> None:
        try:
            self.transport.send(datagram, endpoint)
        except OSError as exc:
            log.warning("udp send to %s failed: %s", endpoint, exc)
            self.stats.drop("wire_write_error")
            return
        self.stats.wire_sent += 1
        self.stats.wire_bytes_out += len(datagram)

    # --- lifecycle ---

    def run(self) -> None:
        self._running = True
        log.info("data path running")
        while self._running:
            for key, _mask in self._selector.select(timeout=TICK_INTERVAL):
                key.data()
            self._service_timers()
        log.info("data path stopped: %s", self.stats.summary())

    def _service_timers(self) -> None:
        now = time.monotonic()
        try:
            for datagram, endpoint in self.codec.tick(now):
                self._transmit(datagram, endpoint)
        except Exception:  # pragma: no cover - defensive
            # A bug in timer handling must not take the tunnel down; forwarding
            # is more important than rekeying on schedule.
            log.exception("codec tick failed")
        if self._on_tick is not None:
            self._on_tick(now)  # type: ignore[operator]

    def stop(self, *_args: object) -> None:
        log.info("stop requested")
        self._running = False

    def install_signal_handlers(self) -> None:
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, self.stop)

    def close(self) -> None:
        self._selector.close()


class PassthroughCodec:
    """Phase 2: encapsulation with no cryptography.

    Exists to prove the plumbing -- TUN read, encapsulate, transmit, receive,
    TUN write, kernel routing -- independently of the handshake. When Phase 4
    swaps in the Noise codec, any breakage is unambiguously cryptographic,
    because this codec already demonstrated the path works.

    Not a fallback and not a runtime option: nothing here is secure, and the
    daemon refuses to select it unless VPNSIM_INSECURE_PASSTHROUGH is set.
    """

    def __init__(self, peer_endpoint: Endpoint | None = None) -> None:
        self.peer_endpoint = peer_endpoint

    def outbound(self, packet: bytes) -> Iterable[tuple[bytes, Endpoint]]:
        if self.peer_endpoint is None:
            # The gateway has not yet heard from the client, so there is nowhere
            # to send this. Dropping is correct: buffering would only deliver a
            # stale packet later.
            return ()
        return ((packet, self.peer_endpoint),)

    def inbound(self, datagram: bytes, src: Endpoint) -> Iterable[bytes]:
        # Learn the peer's endpoint from the traffic itself, so the gateway needs
        # no static client address. The Noise codec does the same, but only after
        # the datagram authenticates -- here there is nothing to authenticate,
        # which is precisely why this codec is not a security boundary.
        if self.peer_endpoint != src:
            log.info("learned peer endpoint %s:%d", *src)
            self.peer_endpoint = src
        return (datagram,)

    def tick(self, now: float) -> Iterable[tuple[bytes, Endpoint]]:
        return ()

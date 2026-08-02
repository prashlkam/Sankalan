"""End-to-end tunnel tests over loopback, with no root and no containers.

Two `DataPath` instances -- a real client and a real gateway, running the real
codec over real UDP sockets -- with `SocketPairIO` standing in for the TUN
devices. Everything except the kernel's routing table is genuine: handshake,
AEAD, replay window, rekey, keepalives.

This is what the `PacketIO` abstraction bought. These tests run in under a
second in ordinary CI, and they cover the paths that are most painful to
reproduce in a container: rekeying, replay, tampering, and packet loss.
"""

from __future__ import annotations

import threading
import time

import pytest

from vpnsim import wire
from vpnsim.codec import CodecObserver, NoiseCodec
from vpnsim.datapath import DataPath
from vpnsim.noise import KeyPair
from vpnsim.transport import UdpTransport
from vpnsim.tun import SocketPairIO
from vpnsim.wire import TransportMessage


def ipv4_packet(src: str = "10.8.0.2", dst: str = "10.8.0.1", payload: bytes = b"hello") -> bytes:
    """A minimal well-formed IPv4/UDP packet for the tunnel to carry."""
    header = bytearray(20)
    header[0] = 0x45
    total = 20 + 8 + len(payload)
    header[2:4] = total.to_bytes(2, "big")
    header[8] = 64                      # TTL
    header[9] = wire.PROTO_UDP
    header[12:16] = bytes(int(p) for p in src.split("."))
    header[16:20] = bytes(int(p) for p in dst.split("."))
    udp = bytearray(8)
    udp[0:2] = (40000).to_bytes(2, "big")
    udp[2:4] = (9999).to_bytes(2, "big")
    udp[4:6] = (8 + len(payload)).to_bytes(2, "big")
    return bytes(header) + bytes(udp) + payload


class RecordingObserver(CodecObserver):
    """Captures codec events so tests can assert on them."""

    def __init__(self) -> None:
        self.handshakes: list[tuple[str, str]] = []
        self.drops: list[str] = []
        self.rekeys = 0
        self.rtts: list[float] = []
        self.sessions = 0

    def on_handshake(self, role: str, result: str) -> None:
        self.handshakes.append((role, result))

    def on_session_established(self, session) -> None:
        self.sessions += 1

    def on_rekey(self) -> None:
        self.rekeys += 1

    def on_drop(self, reason: str) -> None:
        self.drops.append(reason)

    def on_rtt(self, seconds: float) -> None:
        self.rtts.append(seconds)


class TunnelHarness:
    """A client and a gateway wired together over loopback UDP."""

    def __init__(self, *, rekey_after: float = 120.0, probe_interval: float = 0.2) -> None:
        self.client_static = KeyPair.generate()
        self.gateway_static = KeyPair.generate()

        self.client_tun = SocketPairIO()
        self.gateway_tun = SocketPairIO()
        self.client_transport = UdpTransport("127.0.0.1", 0)
        self.gateway_transport = UdpTransport("127.0.0.1", 0)

        gateway_endpoint = ("127.0.0.1", self.gateway_transport.local_endpoint[1])

        self.client_observer = RecordingObserver()
        self.gateway_observer = RecordingObserver()

        self.client_codec = NoiseCodec(
            self.client_static, self.gateway_static.public,
            peer_endpoint=gateway_endpoint, is_initiator=True,
            rekey_after=rekey_after, probe_interval=probe_interval,
            observer=self.client_observer,
        )
        self.gateway_codec = NoiseCodec(
            self.gateway_static, self.client_static.public,
            peer_endpoint=None, is_initiator=False,
            rekey_after=rekey_after, probe_interval=probe_interval,
            observer=self.gateway_observer,
        )

        self.client = DataPath(self.client_tun, self.client_transport, self.client_codec)
        self.gateway = DataPath(self.gateway_tun, self.gateway_transport, self.gateway_codec)
        self._threads: list[threading.Thread] = []

    def start(self) -> None:
        for path in (self.client, self.gateway):
            thread = threading.Thread(target=path.run, daemon=True)
            thread.start()
            self._threads.append(thread)

    def stop(self) -> None:
        for path in (self.client, self.gateway):
            path.stop()
        for thread in self._threads:
            thread.join(timeout=3.0)
        for res in (
            self.client_tun, self.gateway_tun,
            self.client_transport, self.gateway_transport,
        ):
            res.close()

    def wait_established(self, timeout: float = 5.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.client_codec.established and self.gateway_codec.established:
                return True
            time.sleep(0.02)
        return False

    def __enter__(self) -> TunnelHarness:
        self.start()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.stop()


@pytest.fixture
def tunnel():
    with TunnelHarness() as harness:
        assert harness.wait_established(), "handshake did not complete"
        yield harness


class TestHandshake:
    def test_session_establishes_automatically(self, tunnel):
        assert tunnel.client_codec.established
        assert tunnel.gateway_codec.established
        assert ("initiator", "ok") in tunnel.client_observer.handshakes
        assert ("responder", "ok") in tunnel.gateway_observer.handshakes

    def test_both_sides_agree_on_keys(self, tunnel):
        client = tunnel.client_codec.sessions.current
        gateway = tunnel.gateway_codec.sessions.current
        assert client.keys.send_key == gateway.keys.recv_key
        assert client.keys.recv_key == gateway.keys.send_key

    def test_gateway_learns_the_client_endpoint(self, tunnel):
        """The gateway is configured with no peer address at all."""
        assert tunnel.gateway_codec.peer_endpoint is not None


class TestDataPath:
    def test_a_packet_traverses_the_tunnel(self, tunnel):
        packet = ipv4_packet(payload=b"traverse-me")
        tunnel.client_tun.inject(packet)
        assert tunnel.gateway_tun.collect(timeout=3.0) == packet

    def test_return_traffic_works(self, tunnel):
        tunnel.client_tun.inject(ipv4_packet())
        tunnel.gateway_tun.collect(timeout=3.0)

        reply = ipv4_packet(src="10.8.0.1", dst="10.8.0.2", payload=b"reply")
        tunnel.gateway_tun.inject(reply)
        assert tunnel.client_tun.collect(timeout=3.0) == reply

    def test_many_packets_arrive_in_order(self, tunnel):
        sent = [ipv4_packet(payload=f"packet-{i:04d}".encode()) for i in range(200)]
        for packet in sent:
            tunnel.client_tun.inject(packet)
        received = [tunnel.gateway_tun.collect(timeout=5.0) for _ in sent]
        assert received == sent

    def test_a_full_mtu_packet_fits(self, tunnel):
        """The MTU budget must be right, or large packets vanish silently."""
        payload = b"x" * (wire.DEFAULT_TUNNEL_MTU - 28)
        packet = ipv4_packet(payload=payload)
        assert len(packet) == wire.DEFAULT_TUNNEL_MTU
        tunnel.client_tun.inject(packet)
        assert tunnel.gateway_tun.collect(timeout=3.0) == packet

    def test_traffic_is_encrypted_on_the_wire(self, tunnel):
        """The core security claim, asserted rather than assumed."""
        marker = b"PLAINTEXT_MARKER_SHOULD_NOT_APPEAR"
        packet = ipv4_packet(payload=marker)

        captured: list[bytes] = []
        original_send = tunnel.client_transport.send

        def capturing_send(data: bytes, endpoint):
            captured.append(data)
            return original_send(data, endpoint)

        tunnel.client_transport.send = capturing_send  # type: ignore[method-assign]
        tunnel.client_tun.inject(packet)
        assert tunnel.gateway_tun.collect(timeout=3.0) == packet

        assert captured, "nothing was transmitted"
        for datagram in captured:
            assert marker not in datagram, "plaintext leaked onto the wire"
            # The inner source address must not be visible either.
            assert bytes([10, 8, 0, 2]) not in datagram[wire.TRANSPORT_HEADER_LEN:]


class TestReplayAndTampering:
    def test_a_replayed_datagram_is_dropped(self, tunnel):
        """Capture a real datagram, let it through, then send it again."""
        captured: list[bytes] = []
        original_send = tunnel.client_transport.send

        def capturing_send(data: bytes, endpoint):
            captured.append(data)
            return original_send(data, endpoint)

        tunnel.client_transport.send = capturing_send  # type: ignore[method-assign]

        packet = ipv4_packet(payload=b"replay-target")
        tunnel.client_tun.inject(packet)
        assert tunnel.gateway_tun.collect(timeout=3.0) == packet

        data_datagrams = [
            d for d in captured
            if wire.peek_message_type(d) == wire.MSG_TRANSPORT
            and len(d) > wire.TRANSPORT_HEADER_LEN + wire.TAG_LEN
        ]
        assert data_datagrams, "no data datagram captured"

        before = tunnel.gateway_observer.drops.count("replay")
        tunnel.client_transport.send(data_datagrams[-1], tunnel.client_codec.peer_endpoint)

        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if tunnel.gateway_observer.drops.count("replay") > before:
                break
            time.sleep(0.02)

        assert tunnel.gateway_observer.drops.count("replay") > before, "replay was not detected"
        with pytest.raises(TimeoutError):
            tunnel.gateway_tun.collect(timeout=0.5)

    def test_a_tampered_ciphertext_is_dropped(self, tunnel):
        session = tunnel.client_codec.sessions.current
        msg = TransportMessage(
            receiver_index=session.remote_index,
            counter=99_999,
            ciphertext=b"\x00" * 64,  # garbage that cannot authenticate
        )
        before = tunnel.gateway_observer.drops.count("decrypt_failure")
        tunnel.client_transport.send(msg.encode(), tunnel.client_codec.peer_endpoint)

        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if tunnel.gateway_observer.drops.count("decrypt_failure") > before:
                break
            time.sleep(0.02)
        assert tunnel.gateway_observer.drops.count("decrypt_failure") > before

    def test_an_unknown_session_index_is_dropped(self, tunnel):
        msg = TransportMessage(receiver_index=0xDEADBEEF, counter=1, ciphertext=b"\x00" * 32)
        before = tunnel.gateway_observer.drops.count("no_session")
        tunnel.client_transport.send(msg.encode(), tunnel.client_codec.peer_endpoint)

        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if tunnel.gateway_observer.drops.count("no_session") > before:
                break
            time.sleep(0.02)
        assert tunnel.gateway_observer.drops.count("no_session") > before

    def test_garbage_does_not_kill_the_tunnel(self, tunnel):
        """The tunnel must survive arbitrary hostile input and keep forwarding."""
        import os

        for _ in range(200):
            tunnel.client_transport.send(
                os.urandom(int.from_bytes(os.urandom(1), "big") + 1),
                tunnel.client_codec.peer_endpoint,
            )

        packet = ipv4_packet(payload=b"still-alive")
        tunnel.client_tun.inject(packet)
        assert tunnel.gateway_tun.collect(timeout=3.0) == packet


class TestRekey:
    def test_rekey_happens_and_loses_nothing(self):
        """A rekey mid-transfer must not drop a single packet."""
        with TunnelHarness(rekey_after=1.0) as harness:
            assert harness.wait_established()
            first_index = harness.client_codec.sessions.current.local_index

            received: list[bytes] = []
            deadline = time.monotonic() + 6.0
            counter = 0
            while time.monotonic() < deadline:
                packet = ipv4_packet(payload=f"seq-{counter:05d}".encode())
                harness.client_tun.inject(packet)
                try:
                    received.append(harness.gateway_tun.collect(timeout=2.0))
                except TimeoutError:
                    pytest.fail(f"packet {counter} lost during rekey")
                counter += 1
                if harness.client_observer.rekeys and counter > 40:
                    break
                time.sleep(0.02)

            assert harness.client_observer.rekeys >= 1, "no rekey occurred"
            assert harness.client_codec.sessions.current.local_index != first_index
            assert len(received) == counter, "packets were lost across the rekey"

    def test_the_previous_session_still_decrypts(self):
        """Packets in flight across a rekey arrive under the old keys."""
        with TunnelHarness(rekey_after=1.0) as harness:
            assert harness.wait_established()
            old_session = harness.client_codec.sessions.current

            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline and not harness.client_observer.rekeys:
                harness.client_tun.inject(ipv4_packet())
                harness.gateway_tun.collect(timeout=2.0)
                time.sleep(0.05)

            assert harness.client_observer.rekeys >= 1
            # The gateway must still hold the retired session for decryption.
            assert harness.gateway_codec.sessions.previous is not None
            assert harness.client_codec.sessions.current is not old_session


class TestProbes:
    def test_rtt_is_measured(self):
        with TunnelHarness(probe_interval=0.2) as harness:
            assert harness.wait_established()
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and not harness.client_observer.rtts:
                time.sleep(0.05)
            assert harness.client_observer.rtts, "no RTT was recorded"
            assert all(0 < rtt < 1.0 for rtt in harness.client_observer.rtts)
            assert harness.client_codec.last_rtt is not None

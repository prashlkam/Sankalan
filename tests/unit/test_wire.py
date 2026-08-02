"""Tests for the wire format.

Two jobs. First, round-trip correctness. Second -- and more important for the
data plane -- the invariant that no decoder ever raises anything except
WireFormatError. The event loop catches exactly that type; anything else
propagates and kills the tunnel, so a hostile or corrupt datagram would be a
denial of service. The fuzz test below is the guard for that.
"""

from __future__ import annotations

import random
import struct

import pytest

from vpnsim import wire
from vpnsim.wire import (
    HandshakeInit,
    HandshakeResponse,
    ProbePayload,
    TransportMessage,
    WireFormatError,
)


def make_init() -> HandshakeInit:
    return HandshakeInit(
        sender_index=0xDEADBEEF,
        ephemeral=bytes(range(32)),
        encrypted_static=bytes(range(48)),
        encrypted_timestamp=bytes(range(28)),
        mac1=bytes(range(16)),
    )


def make_response() -> HandshakeResponse:
    return HandshakeResponse(
        sender_index=0x11223344,
        receiver_index=0x55667788,
        ephemeral=bytes(range(32)),
        encrypted_empty=bytes(range(16)),
        mac1=bytes(range(16)),
    )


class TestRoundTrip:
    def test_handshake_init(self):
        original = make_init()
        decoded = HandshakeInit.decode(original.encode())
        assert decoded == original

    def test_handshake_response(self):
        original = make_response()
        decoded = HandshakeResponse.decode(original.encode())
        assert decoded == original

    def test_transport(self):
        original = TransportMessage(
            receiver_index=0xCAFEBABE, counter=1 << 40, ciphertext=b"x" * 64
        )
        decoded = TransportMessage.decode(original.encode())
        assert decoded == original

    def test_probe_payload(self):
        original = ProbePayload(seq=99, send_ts_ns=1234567890123)
        assert ProbePayload.decode(original.encode()) == original

    @pytest.mark.parametrize("msg_type", [wire.MSG_PROBE_REQ, wire.MSG_PROBE_RESP])
    def test_probe_messages_reuse_the_transport_frame(self, msg_type):
        original = TransportMessage(
            receiver_index=7, counter=3, ciphertext=b"y" * 32, msg_type=msg_type
        )
        assert TransportMessage.decode(original.encode()).msg_type == msg_type


class TestSizes:
    def test_message_sizes_are_fixed(self):
        # Fixed sizes are what let the decoder reject on length alone, before
        # touching any field.
        assert len(make_init().encode()) == HandshakeInit.SIZE == 132
        assert len(make_response().encode()) == HandshakeResponse.SIZE == 76

    def test_transport_header_is_16_bytes(self):
        msg = TransportMessage(receiver_index=1, counter=2, ciphertext=b"")
        assert len(msg.encode()) == wire.TRANSPORT_HEADER_LEN == 16

    def test_mtu_budget_is_consistent(self):
        """The MTU must leave room for every byte of encapsulation."""
        assert wire.TUNNEL_OVERHEAD == 20 + 8 + 16 + 16
        assert wire.MAX_INNER_MTU == wire.UNDERLAY_MTU - wire.TUNNEL_OVERHEAD
        assert wire.DEFAULT_TUNNEL_MTU <= wire.MAX_INNER_MTU

    def test_a_full_mtu_packet_fits_in_one_datagram(self):
        payload = b"\x00" * (wire.DEFAULT_TUNNEL_MTU + wire.TAG_LEN)
        msg = TransportMessage(receiver_index=1, counter=1, ciphertext=payload)
        on_wire = len(msg.encode()) + 20 + 8  # plus outer IP and UDP
        assert on_wire <= wire.UNDERLAY_MTU


class TestNonce:
    def test_nonce_layout_matches_wireguard(self):
        msg = TransportMessage(receiver_index=0, counter=1, ciphertext=b"")
        assert msg.aead_nonce() == b"\x00\x00\x00\x00" + struct.pack("<Q", 1)
        assert len(msg.aead_nonce()) == 12

    def test_distinct_counters_give_distinct_nonces(self):
        """Nonce reuse under one key would be catastrophic; counters prevent it."""
        nonces = {
            TransportMessage(receiver_index=0, counter=c, ciphertext=b"").aead_nonce()
            for c in range(1000)
        }
        assert len(nonces) == 1000


class TestKeepalive:
    def test_tag_only_payload_is_a_keepalive(self):
        msg = TransportMessage(receiver_index=1, counter=1, ciphertext=b"\x00" * wire.TAG_LEN)
        assert msg.is_keepalive

    def test_a_data_packet_is_not_a_keepalive(self):
        msg = TransportMessage(receiver_index=1, counter=1, ciphertext=b"\x00" * 64)
        assert not msg.is_keepalive

    def test_a_probe_is_not_a_keepalive(self):
        msg = TransportMessage(
            receiver_index=1, counter=1, ciphertext=b"\x00" * 16,
            msg_type=wire.MSG_PROBE_REQ,
        )
        assert not msg.is_keepalive


class TestRejection:
    def test_empty_buffer(self):
        with pytest.raises(WireFormatError, match="empty"):
            wire.peek_message_type(b"")

    @pytest.mark.parametrize("length", [0, 1, 131, 133, 500])
    def test_init_rejects_wrong_length(self, length):
        with pytest.raises(WireFormatError, match="132 bytes"):
            HandshakeInit.decode(b"\x01" + b"\x00" * (length - 1) if length else b"")

    def test_init_rejects_wrong_type_byte(self):
        buf = bytearray(make_init().encode())
        buf[0] = wire.MSG_TRANSPORT
        with pytest.raises(WireFormatError, match="expected type 1"):
            HandshakeInit.decode(bytes(buf))

    def test_response_rejects_wrong_type_byte(self):
        buf = bytearray(make_response().encode())
        buf[0] = wire.MSG_HANDSHAKE_INIT
        with pytest.raises(WireFormatError, match="expected type 2"):
            HandshakeResponse.decode(bytes(buf))

    def test_transport_rejects_a_frame_too_short_to_hold_a_tag(self):
        """Below header+tag there cannot be an authenticated payload at all."""
        with pytest.raises(WireFormatError, match="at least"):
            TransportMessage.decode(b"\x04" + b"\x00" * 20)

    def test_transport_rejects_a_handshake_type(self):
        buf = bytearray(TransportMessage(receiver_index=1, counter=1, ciphertext=b"z" * 16).encode())
        buf[0] = wire.MSG_HANDSHAKE_INIT
        with pytest.raises(WireFormatError, match="not a transport message"):
            TransportMessage.decode(bytes(buf))

    def test_transport_rejects_the_reserved_cookie_type(self):
        """Type 3 is reserved and never handled -- see docs/architecture.md."""
        buf = bytearray(TransportMessage(receiver_index=1, counter=1, ciphertext=b"z" * 16).encode())
        buf[0] = wire.MSG_COOKIE_REPLY
        with pytest.raises(WireFormatError):
            TransportMessage.decode(bytes(buf))

    def test_probe_payload_rejects_wrong_length(self):
        with pytest.raises(WireFormatError, match="16 bytes"):
            ProbePayload.decode(b"\x00" * 8)


class TestFuzz:
    """No decoder may raise anything but WireFormatError. Ever."""

    DECODERS = [
        HandshakeInit.decode,
        HandshakeResponse.decode,
        TransportMessage.decode,
        ProbePayload.decode,
        wire.peek_message_type,
    ]

    def test_random_garbage_never_escapes_as_an_unexpected_exception(self):
        rng = random.Random(20260802)  # seeded: a failure must be reproducible
        for _ in range(4000):
            buf = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 200)))
            for decode in self.DECODERS:
                try:
                    decode(buf)
                except WireFormatError:
                    pass
                except Exception as exc:  # noqa: BLE001 - that is the point
                    pytest.fail(
                        f"{decode.__qualname__} raised {type(exc).__name__} "
                        f"on {buf.hex()[:80]!r}: {exc}"
                    )

    def test_truncations_of_valid_messages_are_handled(self):
        """Truncation is what a real MTU or socket problem actually looks like."""
        for full in (make_init().encode(), make_response().encode()):
            for cut in range(len(full)):
                for decode in self.DECODERS:
                    try:
                        decode(full[:cut])
                    except WireFormatError:
                        pass
                    except Exception as exc:  # noqa: BLE001
                        pytest.fail(f"{decode.__qualname__} raised {type(exc).__name__}: {exc}")

    def test_every_leading_byte_value_is_survivable(self):
        for first in range(256):
            buf = bytes([first]) + b"\x00" * 200
            for decode in self.DECODERS:
                try:
                    decode(buf)
                except WireFormatError:
                    pass
                except Exception as exc:  # noqa: BLE001
                    pytest.fail(f"type={first}: {decode.__qualname__} raised {exc!r}")


class TestFlowKey:
    @staticmethod
    def ipv4(proto: int, src: str, dst: str, payload: bytes = b"", ihl: int = 5) -> bytes:
        header = bytearray(ihl * 4)
        header[0] = 0x40 | ihl
        header[9] = proto
        header[12:16] = bytes(int(p) for p in src.split("."))
        header[16:20] = bytes(int(p) for p in dst.split("."))
        return bytes(header) + payload

    def test_tcp_ports_are_extracted(self):
        pkt = self.ipv4(wire.PROTO_TCP, "10.8.0.2", "172.29.0.30", struct.pack(">HH", 51234, 80))
        key = wire.parse_flow_key(pkt)
        assert key is not None
        assert (key.src_ip, key.dst_ip) == ("10.8.0.2", "172.29.0.30")
        assert (key.src_port, key.dst_port, key.proto) == (51234, 80, wire.PROTO_TCP)

    def test_udp_ports_are_extracted(self):
        pkt = self.ipv4(wire.PROTO_UDP, "10.8.0.2", "172.29.0.32", struct.pack(">HH", 40000, 53))
        key = wire.parse_flow_key(pkt)
        assert key is not None
        assert (key.src_port, key.dst_port) == (40000, 53)

    def test_icmp_has_no_ports(self):
        key = wire.parse_flow_key(self.ipv4(wire.PROTO_ICMP, "10.8.0.2", "10.8.0.1", b"\x08\x00"))
        assert key is not None
        assert (key.src_port, key.dst_port) == (0, 0)

    def test_options_shift_the_transport_header(self):
        """A non-minimal IHL must be honoured or the ports come out as garbage."""
        pkt = self.ipv4(
            wire.PROTO_TCP, "10.8.0.2", "172.29.0.30", struct.pack(">HH", 1234, 443), ihl=6
        )
        key = wire.parse_flow_key(pkt)
        assert key is not None
        assert (key.src_port, key.dst_port) == (1234, 443)

    def test_ipv6_returns_none_rather_than_guessing(self):
        """Validated by Phase 0: IPv6 autoconf traffic really does show up."""
        assert wire.parse_flow_key(b"\x60" + b"\x00" * 60) is None

    def test_truncated_packet_returns_none(self):
        assert wire.parse_flow_key(b"\x45\x00\x00") is None

    def test_empty_packet_returns_none(self):
        assert wire.parse_flow_key(b"") is None

    def test_bogus_ihl_returns_none(self):
        pkt = bytearray(self.ipv4(wire.PROTO_TCP, "1.2.3.4", "5.6.7.8"))
        pkt[0] = 0x40 | 2  # IHL below the 20-byte minimum
        assert wire.parse_flow_key(bytes(pkt)) is None

    def test_later_fragments_do_not_invent_ports(self):
        pkt = bytearray(self.ipv4(wire.PROTO_TCP, "1.2.3.4", "5.6.7.8", b"\xde\xad\xbe\xef"))
        struct.pack_into(">H", pkt, 6, 0x00B9)  # non-zero fragment offset
        key = wire.parse_flow_key(bytes(pkt))
        assert key is not None
        assert (key.src_port, key.dst_port) == (0, 0)

    def test_never_raises_on_arbitrary_input(self):
        rng = random.Random(7)
        for _ in range(2000):
            buf = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 80)))
            wire.parse_flow_key(buf)  # must not raise

"""Wire format for the vpnsim tunnel protocol.

The framing is deliberately shaped like WireGuard's: same message taxonomy, same
16-byte transport header, same little-endian encoding, same "fixed-size messages
so there is nothing to length-prefix" philosophy. Deviations are called out in
docs/architecture.md; the load-bearing ones are visible here:

  * mac2 / cookie-reply is omitted entirely. WireGuard uses it for DoS mitigation
    under load, which the proposal puts explicitly out of scope. Message type 3
    stays reserved so the numbering does not drift from WireGuard's.
  * Message types 5 and 6 (probe request/response) are a vpnsim extension. They
    carry the round-trip latency measurement that the monitoring layer needs.
    They reuse the transport header verbatim, so they are encrypted with the
    session keys and covered by the same replay window as data traffic.

Every decoder in this module raises WireFormatError -- and nothing else -- on
malformed input. The data-plane event loop treats that as "count a drop and move
on", so a decoder that raised something unexpected would take down the tunnel.
tests/unit/test_wire.py fuzzes this property directly.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import ClassVar, Final

# --- Message types (WireGuard-compatible numbering) --------------------------

MSG_HANDSHAKE_INIT: Final = 1
MSG_HANDSHAKE_RESP: Final = 2
MSG_COOKIE_REPLY: Final = 3  # Reserved, never emitted. See module docstring.
MSG_TRANSPORT: Final = 4
MSG_PROBE_REQ: Final = 5  # vpnsim extension
MSG_PROBE_RESP: Final = 6  # vpnsim extension

# --- Primitive sizes ---------------------------------------------------------

KEY_LEN: Final = 32  # X25519 public key
TAG_LEN: Final = 16  # Poly1305 authentication tag
MAC_LEN: Final = 16  # keyed-BLAKE2s mac1
TIMESTAMP_LEN: Final = 12  # TAI64N

# An AEAD ciphertext is always plaintext length plus the tag.
ENC_STATIC_LEN: Final = KEY_LEN + TAG_LEN  # 48
ENC_TIMESTAMP_LEN: Final = TIMESTAMP_LEN + TAG_LEN  # 28
ENC_EMPTY_LEN: Final = TAG_LEN  # 16

TRANSPORT_HEADER_LEN: Final = 16
PROBE_PAYLOAD_LEN: Final = 16  # u64 sequence + u64 send timestamp (ns)

# --- MTU accounting ----------------------------------------------------------
#
# Underlay MTU 1500
#   - outer IPv4 header      20
#   - outer UDP header        8
#   - transport header       16
#   - Poly1305 tag           16
#   = 1440 bytes of inner packet available.
#
# We use 1420 (WireGuard's default) rather than the 1440 ceiling, so the tunnel
# keeps working if the underlay ever carries a little extra encapsulation.
UNDERLAY_MTU: Final = 1500
TUNNEL_OVERHEAD: Final = 20 + 8 + TRANSPORT_HEADER_LEN + TAG_LEN  # 60
MAX_INNER_MTU: Final = UNDERLAY_MTU - TUNNEL_OVERHEAD  # 1440
DEFAULT_TUNNEL_MTU: Final = 1420


class WireFormatError(ValueError):
    """A buffer could not be decoded. The only exception this module raises."""


# --- Struct layouts ----------------------------------------------------------
#
# WireGuard is little-endian on the wire; we match it. The three reserved bytes
# after the type byte exist purely to align the following u32 -- they are sent
# as zero and ignored on receipt (as WireGuard does), never validated, so that
# they stay available as a future extension point.

_INIT_FMT: Final = struct.Struct(f"<B3sI{KEY_LEN}s{ENC_STATIC_LEN}s{ENC_TIMESTAMP_LEN}s{MAC_LEN}s")
_RESP_FMT: Final = struct.Struct(f"<B3sII{KEY_LEN}s{ENC_EMPTY_LEN}s{MAC_LEN}s")
_TRANSPORT_FMT: Final = struct.Struct("<B3sIQ")

HANDSHAKE_INIT_LEN: Final = _INIT_FMT.size  # 132
HANDSHAKE_RESP_LEN: Final = _RESP_FMT.size  # 76

_ZERO3: Final = b"\x00\x00\x00"


def peek_message_type(buf: bytes) -> int:
    """Return the message type of ``buf`` without decoding the rest of it.

    The event loop demultiplexes on this before committing to a decoder.
    """
    if not buf:
        raise WireFormatError("empty datagram")
    return buf[0]


@dataclass(slots=True)
class HandshakeInit:
    """Message type 1: initiator -> responder.

    Layout (132 bytes)::

        u8   type = 1
        u8   reserved[3]
        u32  sender_index
        u8   ephemeral[32]
        u8   encrypted_static[48]      AEAD(k, 0, S_pub_i, h)
        u8   encrypted_timestamp[28]   AEAD(k, 0, TAI64N,  h)
        u8   mac1[16]
    """

    sender_index: int
    ephemeral: bytes
    encrypted_static: bytes
    encrypted_timestamp: bytes
    mac1: bytes = b"\x00" * MAC_LEN

    SIZE: ClassVar[int] = HANDSHAKE_INIT_LEN

    def encode(self) -> bytes:
        return _INIT_FMT.pack(
            MSG_HANDSHAKE_INIT,
            _ZERO3,
            self.sender_index,
            self.ephemeral,
            self.encrypted_static,
            self.encrypted_timestamp,
            self.mac1,
        )

    def mac1_input(self) -> bytes:
        """The prefix of the encoded message that mac1 is computed over.

        mac1 authenticates everything preceding it, so it must be computed
        against a serialization in which the mac1 field is not yet present.
        """
        return self.encode()[: self.SIZE - MAC_LEN]

    @classmethod
    def decode(cls, buf: bytes) -> HandshakeInit:
        if len(buf) != cls.SIZE:
            raise WireFormatError(f"handshake init must be {cls.SIZE} bytes, got {len(buf)}")
        msg_type, _rsv, sender_index, eph, enc_static, enc_ts, mac1 = _INIT_FMT.unpack(buf)
        if msg_type != MSG_HANDSHAKE_INIT:
            raise WireFormatError(f"expected type {MSG_HANDSHAKE_INIT}, got {msg_type}")
        return cls(
            sender_index=sender_index,
            ephemeral=eph,
            encrypted_static=enc_static,
            encrypted_timestamp=enc_ts,
            mac1=mac1,
        )


@dataclass(slots=True)
class HandshakeResponse:
    """Message type 2: responder -> initiator.

    Layout (76 bytes)::

        u8   type = 2
        u8   reserved[3]
        u32  sender_index
        u32  receiver_index
        u8   ephemeral[32]
        u8   encrypted_empty[16]   AEAD(k, 0, b"", h) -- authenticates the
                                   transcript without carrying a payload
        u8   mac1[16]
    """

    sender_index: int
    receiver_index: int
    ephemeral: bytes
    encrypted_empty: bytes
    mac1: bytes = b"\x00" * MAC_LEN

    SIZE: ClassVar[int] = HANDSHAKE_RESP_LEN

    def encode(self) -> bytes:
        return _RESP_FMT.pack(
            MSG_HANDSHAKE_RESP,
            _ZERO3,
            self.sender_index,
            self.receiver_index,
            self.ephemeral,
            self.encrypted_empty,
            self.mac1,
        )

    def mac1_input(self) -> bytes:
        return self.encode()[: self.SIZE - MAC_LEN]

    @classmethod
    def decode(cls, buf: bytes) -> HandshakeResponse:
        if len(buf) != cls.SIZE:
            raise WireFormatError(f"handshake response must be {cls.SIZE} bytes, got {len(buf)}")
        msg_type, _rsv, sender_index, receiver_index, eph, enc_empty, mac1 = _RESP_FMT.unpack(buf)
        if msg_type != MSG_HANDSHAKE_RESP:
            raise WireFormatError(f"expected type {MSG_HANDSHAKE_RESP}, got {msg_type}")
        return cls(
            sender_index=sender_index,
            receiver_index=receiver_index,
            ephemeral=eph,
            encrypted_empty=enc_empty,
            mac1=mac1,
        )


@dataclass(slots=True)
class TransportMessage:
    """Message types 4, 5 and 6: an AEAD-sealed payload on an established session.

    Layout (16 + N bytes)::

        u8   type          4 = data, 5 = probe request, 6 = probe response
        u8   reserved[3]
        u32  receiver_index    the *peer's* index for this session
        u64  counter           nonce source and replay-window position
        u8   ciphertext[N]     includes the trailing 16-byte Poly1305 tag

    A zero-length inner payload (ciphertext == tag only) is the keepalive, which
    is exactly how WireGuard signals liveness without carrying data.
    """

    receiver_index: int
    counter: int
    ciphertext: bytes
    msg_type: int = MSG_TRANSPORT

    HEADER_SIZE: ClassVar[int] = TRANSPORT_HEADER_LEN
    VALID_TYPES: ClassVar[frozenset[int]] = frozenset(
        {MSG_TRANSPORT, MSG_PROBE_REQ, MSG_PROBE_RESP}
    )

    def encode(self) -> bytes:
        return (
            _TRANSPORT_FMT.pack(self.msg_type, _ZERO3, self.receiver_index, self.counter)
            + self.ciphertext
        )

    @property
    def is_keepalive(self) -> bool:
        return self.msg_type == MSG_TRANSPORT and len(self.ciphertext) == TAG_LEN

    @classmethod
    def decode(cls, buf: bytes) -> TransportMessage:
        if len(buf) < cls.HEADER_SIZE + TAG_LEN:
            raise WireFormatError(
                f"transport message must be at least {cls.HEADER_SIZE + TAG_LEN} bytes, "
                f"got {len(buf)}"
            )
        msg_type, _rsv, receiver_index, counter = _TRANSPORT_FMT.unpack_from(buf)
        if msg_type not in cls.VALID_TYPES:
            raise WireFormatError(f"not a transport message type: {msg_type}")
        return cls(
            receiver_index=receiver_index,
            counter=counter,
            ciphertext=buf[cls.HEADER_SIZE :],
            msg_type=msg_type,
        )

    def aead_nonce(self) -> bytes:
        """ChaCha20-Poly1305 nonce: 4 zero bytes followed by the LE counter.

        Matching WireGuard exactly. The counter is strictly increasing within a
        session and a session is rekeyed long before it could wrap, so a nonce is
        never reused under a given key.
        """
        return b"\x00\x00\x00\x00" + struct.pack("<Q", self.counter)


@dataclass(slots=True)
class ProbePayload:
    """Inner payload of a probe request/response, sealed inside a TransportMessage.

    The responder echoes ``seq`` and ``send_ts_ns`` untouched, so the initiator
    computes RTT purely from its own clock -- no clock synchronisation between
    nodes is assumed or required.
    """

    seq: int
    send_ts_ns: int

    _FMT: ClassVar[struct.Struct] = struct.Struct("<QQ")
    SIZE: ClassVar[int] = PROBE_PAYLOAD_LEN

    def encode(self) -> bytes:
        return self._FMT.pack(self.seq, self.send_ts_ns)

    @classmethod
    def decode(cls, buf: bytes) -> ProbePayload:
        if len(buf) != cls.SIZE:
            raise WireFormatError(f"probe payload must be {cls.SIZE} bytes, got {len(buf)}")
        seq, send_ts_ns = cls._FMT.unpack(buf)
        return cls(seq=seq, send_ts_ns=send_ts_ns)


# --- Inner-packet inspection -------------------------------------------------
#
# The flow logger needs a 5-tuple from each decrypted packet. This is a
# deliberately minimal IPv4 parser: it reads headers only and never looks past
# the transport ports, which keeps us inside the proposal's non-goal of "no deep
# packet inspection -- analytics work on metadata, not payload".

PROTO_ICMP: Final = 1
PROTO_TCP: Final = 6
PROTO_UDP: Final = 17


@dataclass(slots=True)
class FlowKey:
    """The 5-tuple of an inner packet, for flow accounting."""

    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: int

    def __str__(self) -> str:
        return f"{self.src_ip}:{self.src_port}->{self.dst_ip}:{self.dst_port}/{self.proto}"


_IPV4_MIN_HEADER: Final = 20


def parse_flow_key(packet: bytes) -> FlowKey | None:
    """Extract the 5-tuple from an inner IPv4 packet.

    Returns ``None`` -- rather than raising -- for anything this parser does not
    understand (IPv6, truncated packets, fragments after the first). Flow
    accounting is best-effort telemetry and must never interfere with
    forwarding: an unparseable packet is still a perfectly valid packet to
    tunnel, it just does not get a flow row.
    """
    if len(packet) < _IPV4_MIN_HEADER:
        return None
    version_ihl = packet[0]
    if version_ihl >> 4 != 4:
        return None  # IPv6 and friends: counted in aggregate, not per-flow.
    ihl = (version_ihl & 0x0F) * 4
    if ihl < _IPV4_MIN_HEADER or len(packet) < ihl:
        return None

    proto = packet[9]
    src_ip = ".".join(str(b) for b in packet[12:16])
    dst_ip = ".".join(str(b) for b in packet[16:20])

    # A non-zero fragment offset means the L4 header lives in the first fragment,
    # not this one. Attributing ports here would invent data.
    frag_offset = struct.unpack_from(">H", packet, 6)[0] & 0x1FFF

    src_port = dst_port = 0
    if proto in (PROTO_TCP, PROTO_UDP) and frag_offset == 0 and len(packet) >= ihl + 4:
        src_port, dst_port = struct.unpack_from(">HH", packet, ihl)

    return FlowKey(
        src_ip=src_ip, dst_ip=dst_ip, src_port=src_port, dst_port=dst_port, proto=proto
    )

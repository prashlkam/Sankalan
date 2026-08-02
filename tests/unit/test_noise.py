"""Tests for the Noise_IK handshake.

The central property is that two parties who exchange only the two handshake
messages independently arrive at identical, mirrored keys. Everything else here
guards a specific attack the construction is supposed to defeat.
"""

from __future__ import annotations

import struct
import time

import pytest

from vpnsim import noise
from vpnsim.noise import Handshake, KeyPair, NoiseError, TimestampGuard
from vpnsim.wire import HandshakeInit, HandshakeResponse


@pytest.fixture
def peers() -> tuple[KeyPair, KeyPair]:
    """Static keypairs for an initiator and a responder."""
    return KeyPair.generate(), KeyPair.generate()


def complete_handshake(
    initiator_static: KeyPair, responder_static: KeyPair
) -> tuple[noise.TransportKeys, noise.TransportKeys]:
    """Drive a full exchange and return (initiator_keys, responder_keys)."""
    initiator = Handshake(initiator_static, responder_static.public)
    responder = Handshake(responder_static, initiator_static.public)

    init_msg = initiator.create_initiation()
    # Force a serialization round trip: the parties must agree through bytes on
    # the wire, not through shared Python objects.
    init_msg = HandshakeInit.decode(init_msg.encode())

    responder.consume_initiation(init_msg)
    resp_msg, responder_keys = responder.create_response()
    resp_msg = HandshakeResponse.decode(resp_msg.encode())

    initiator_keys = initiator.consume_response(resp_msg)
    return initiator_keys, responder_keys


class TestHandshakeSuccess:
    def test_both_sides_derive_mirrored_keys(self, peers):
        """The whole point: agreement on keys without ever sending one."""
        init_keys, resp_keys = complete_handshake(*peers)

        assert init_keys.send_key == resp_keys.recv_key
        assert init_keys.recv_key == resp_keys.send_key
        assert init_keys.send_key != init_keys.recv_key, "directions must differ"

    def test_session_indices_cross_reference(self, peers):
        init_keys, resp_keys = complete_handshake(*peers)
        assert init_keys.local_index == resp_keys.remote_index
        assert init_keys.remote_index == resp_keys.local_index

    def test_roles_are_recorded(self, peers):
        init_keys, resp_keys = complete_handshake(*peers)
        assert init_keys.is_initiator is True
        assert resp_keys.is_initiator is False

    def test_each_handshake_is_unique(self, peers):
        """Fresh ephemerals every time -- this is what forward secrecy rests on."""
        first, _ = complete_handshake(*peers)
        second, _ = complete_handshake(*peers)
        assert first.send_key != second.send_key
        assert first.recv_key != second.recv_key

    def test_initiator_identity_is_not_sent_in_clear(self, peers):
        """Identity hiding: the static key must not appear on the wire."""
        initiator_static, responder_static = peers
        initiator = Handshake(initiator_static, responder_static.public)
        wire_bytes = initiator.create_initiation().encode()
        assert initiator_static.public not in wire_bytes


class TestHandshakeRejection:
    def test_mac1_rejects_a_peer_who_does_not_know_our_public_key(self, peers):
        """mac1 is the cheap filter: reject before doing any X25519 work."""
        initiator_static, responder_static = peers
        stranger = KeyPair.generate()

        # An initiator aimed at the wrong responder key produces a wrong mac1.
        initiator = Handshake(initiator_static, stranger.public)
        msg = initiator.create_initiation()

        responder = Handshake(responder_static, initiator_static.public)
        with pytest.raises(NoiseError, match="mac1"):
            responder.consume_initiation(msg)

    def test_unknown_initiator_is_rejected(self, peers):
        """A valid handshake from a peer we were not configured for must fail."""
        _, responder_static = peers
        stranger = KeyPair.generate()
        expected_peer = KeyPair.generate()

        initiator = Handshake(stranger, responder_static.public)
        msg = initiator.create_initiation()

        responder = Handshake(responder_static, expected_peer.public)
        with pytest.raises(NoiseError, match="does not match the configured peer"):
            responder.consume_initiation(msg)

    def test_tampered_static_field_fails_authentication(self, peers):
        initiator_static, responder_static = peers
        initiator = Handshake(initiator_static, responder_static.public)
        msg = initiator.create_initiation()

        flipped = bytearray(msg.encrypted_static)
        flipped[0] ^= 0x01
        msg.encrypted_static = bytes(flipped)
        # mac1 covers the message, so recompute it -- otherwise we would only be
        # testing mac1 again rather than the AEAD.
        msg.mac1 = Handshake.compute_mac1(responder_static.public, msg.mac1_input())

        responder = Handshake(responder_static, initiator_static.public)
        with pytest.raises(NoiseError, match="AEAD authentication failed"):
            responder.consume_initiation(msg)

    def test_tampered_timestamp_fails_authentication(self, peers):
        initiator_static, responder_static = peers
        initiator = Handshake(initiator_static, responder_static.public)
        msg = initiator.create_initiation()

        flipped = bytearray(msg.encrypted_timestamp)
        flipped[-1] ^= 0xFF
        msg.encrypted_timestamp = bytes(flipped)
        msg.mac1 = Handshake.compute_mac1(responder_static.public, msg.mac1_input())

        responder = Handshake(responder_static, initiator_static.public)
        with pytest.raises(NoiseError):
            responder.consume_initiation(msg)

    def test_response_bound_to_the_right_session(self, peers):
        """A response carrying someone else's receiver_index must be refused."""
        initiator_static, responder_static = peers
        initiator = Handshake(initiator_static, responder_static.public)
        responder = Handshake(responder_static, initiator_static.public)

        responder.consume_initiation(initiator.create_initiation())
        resp_msg, _ = responder.create_response()
        resp_msg.receiver_index ^= 0xFFFF

        with pytest.raises(NoiseError, match="addressed to index"):
            initiator.consume_response(resp_msg)

    def test_response_from_an_impostor_fails_key_confirmation(self, peers):
        """Only a party that derived the same transcript can seal encrypted_empty."""
        initiator_static, responder_static = peers
        initiator = Handshake(initiator_static, responder_static.public)
        init_msg = initiator.create_initiation()

        # An impostor cannot read the initiation at all (it lacks the
        # responder's static private key), so the best it can do is forge a
        # response with the correct shape but a transcript it never derived.
        forged = HandshakeResponse(
            sender_index=1234,
            receiver_index=init_msg.sender_index,
            ephemeral=KeyPair.generate().public,
            encrypted_empty=b"\x00" * 16,
        )
        forged.mac1 = Handshake.compute_mac1(initiator_static.public, forged.mac1_input())

        with pytest.raises(NoiseError):
            initiator.consume_response(forged)

    def test_bad_public_key_length_is_rejected(self):
        with pytest.raises(NoiseError, match="32 bytes"):
            Handshake(KeyPair.generate(), b"too short")


class TestTimestampGuard:
    def test_accepts_increasing_timestamps(self):
        guard = TimestampGuard()
        guard.check(noise.tai64n(1000.0))
        guard.check(noise.tai64n(1001.0))

    def test_rejects_a_replayed_timestamp(self):
        """A captured initiation must not be usable a second time."""
        guard = TimestampGuard()
        stamp = noise.tai64n(1000.0)
        guard.check(stamp)
        with pytest.raises(NoiseError, match="replayed or out-of-order"):
            guard.check(stamp)

    def test_rejects_an_older_timestamp(self):
        guard = TimestampGuard()
        guard.check(noise.tai64n(2000.0))
        with pytest.raises(NoiseError, match="replayed or out-of-order"):
            guard.check(noise.tai64n(1999.0))

    def test_rejects_malformed_timestamp(self):
        with pytest.raises(NoiseError, match="malformed"):
            TimestampGuard().check(b"\x00" * 5)

    def test_tai64n_is_lexicographically_ordered(self):
        """Byte comparison must match time order, which is why TAI64N is used."""
        stamps = [noise.tai64n(t) for t in (100.0, 100.5, 101.0, 2_000_000.0)]
        assert stamps == sorted(stamps)

    def test_tai64n_encodes_the_expected_epoch(self):
        stamp = noise.tai64n(0.0)
        seconds, nanos = struct.unpack(">QI", stamp)
        assert seconds == 1 << 62
        assert nanos == 0


class TestPrimitives:
    def test_kdf_outputs_are_distinct_and_deterministic(self):
        ck = noise.hash_(b"seed")
        a1, a2 = noise.kdf2(ck, b"input")
        b1, b2 = noise.kdf2(ck, b"input")
        assert (a1, a2) == (b1, b2), "KDF must be deterministic"
        assert a1 != a2, "KDF outputs must be independent"

        c1, c2, c3 = noise.kdf3(ck, b"input")
        assert len({c1, c2, c3}) == 3

    def test_kdf1_is_the_prefix_of_kdf2(self):
        """kdf1/kdf2/kdf3 must agree on their shared outputs."""
        ck = noise.hash_(b"seed")
        assert noise.kdf1(ck, b"x") == noise.kdf2(ck, b"x")[0] == noise.kdf3(ck, b"x")[0]

    def test_aead_round_trip(self):
        key = b"\x11" * 32
        sealed = noise.aead_encrypt(key, 7, b"payload", b"aad")
        assert noise.aead_decrypt(key, 7, sealed, b"aad") == b"payload"

    def test_aead_rejects_wrong_aad(self):
        key = b"\x11" * 32
        sealed = noise.aead_encrypt(key, 7, b"payload", b"aad")
        with pytest.raises(NoiseError):
            noise.aead_decrypt(key, 7, sealed, b"different")

    def test_aead_rejects_wrong_counter(self):
        """The counter is the nonce, so it is authenticated implicitly."""
        key = b"\x11" * 32
        sealed = noise.aead_encrypt(key, 7, b"payload", b"aad")
        with pytest.raises(NoiseError):
            noise.aead_decrypt(key, 8, sealed, b"aad")

    def test_keypair_round_trips_through_bytes(self):
        kp = KeyPair.generate()
        restored = KeyPair.from_private_bytes(noise.private_bytes(kp.private))
        assert restored.public == kp.public

    def test_key_files_round_trip(self, tmp_path):
        written = noise.write_keypair(str(tmp_path), "node")
        loaded = noise.load_keypair(str(tmp_path / "node.key"))
        assert loaded.public == written.public
        assert noise.load_public_key(str(tmp_path / "node.pub")) == written.public

    def test_private_key_file_is_not_world_readable(self, tmp_path):
        import os
        import stat

        noise.write_keypair(str(tmp_path), "node")
        mode = os.stat(tmp_path / "node.key").st_mode
        assert not (mode & (stat.S_IRGRP | stat.S_IROTH)), "private key must be 0600"

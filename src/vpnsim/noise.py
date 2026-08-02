"""The Noise_IK handshake, implemented the way WireGuard does it.

This is a faithful implementation of WireGuard's handshake rather than a
simplified X25519 exchange, because the interesting properties only emerge from
the full construction:

*Forward secrecy* -- session keys derive from ephemeral keys mixed into a
chaining key. Compromising a static private key later does not decrypt traffic
captured earlier.

*Identity hiding* -- the initiator's static public key travels encrypted, under a
key derived from a DH against the responder's static key. A passive observer
cannot tell who is connecting.

*Key confirmation and transcript binding* -- every message and every DH output is
mixed into a running hash used as AEAD associated data, so tampering anywhere in
the transcript makes the next decryption fail.

The three DHs of Noise_IK, in order:
    es   DH(e_i, s_r)   binds the initiator's ephemeral to the responder's identity
    ss   DH(s_i, s_r)   authenticates the initiator, and encrypts the timestamp
    ee   DH(e_r, e_i)   the forward-secret contribution
    se   DH(e_r, s_i)   authenticates the responder to the initiator

Deviations from WireGuard, all deliberate (see docs/architecture.md):

  * `mac2` and the cookie-reply mechanism are omitted. They exist for DoS
    mitigation under load, which the proposal puts explicitly out of scope.
    `mac1` is implemented, since it is what cheaply rejects packets from peers
    that do not even know the responder's public key.
  * IDENTIFIER is a vpnsim string, so this deliberately does not interoperate
    with real WireGuard. Simulating the mechanics is the goal; impersonating a
    real implementation on the wire is not.

The pre-shared key is supported and defaults to all zeros, which is exactly
WireGuard's own default -- so the KDF3 psk step below is not an invention, it is
what WireGuard executes when no PSK is configured.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import struct
import time
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.exceptions import InvalidTag

from .wire import (
    ENC_EMPTY_LEN,
    ENC_STATIC_LEN,
    ENC_TIMESTAMP_LEN,
    KEY_LEN,
    MAC_LEN,
    HandshakeInit,
    HandshakeResponse,
)

# --- Protocol constants ------------------------------------------------------

# Matches WireGuard: we use the same cipher suite and the same psk2 variant.
CONSTRUCTION = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
# Ours, not WireGuard's -- this is the deliberate interop break.
IDENTIFIER = b"vpnsim v1 local VPN simulator"
LABEL_MAC1 = b"mac1----"

ZERO_KEY = b"\x00" * KEY_LEN
ZERO_NONCE = b"\x00" * 12

HASH_LEN = 32


class NoiseError(Exception):
    """A handshake message failed to authenticate or was malformed."""


# --- Primitives --------------------------------------------------------------


def hash_(*parts: bytes) -> bytes:
    """BLAKE2s-256 over the concatenation of the parts."""
    h = hashlib.blake2s(digest_size=HASH_LEN)
    for p in parts:
        h.update(p)
    return h.digest()


def mac(key: bytes, data: bytes) -> bytes:
    """Keyed BLAKE2s, truncated to 16 bytes -- WireGuard's MAC construction."""
    return hashlib.blake2s(data, digest_size=MAC_LEN, key=key).digest()


def _hmac_blake2s(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.blake2s).digest()


def kdf1(chaining_key: bytes, data: bytes) -> bytes:
    """HKDF-style expansion producing one 32-byte output."""
    tau0 = _hmac_blake2s(chaining_key, data)
    return _hmac_blake2s(tau0, b"\x01")


def kdf2(chaining_key: bytes, data: bytes) -> tuple[bytes, bytes]:
    """Two outputs: the new chaining key and a cipher key."""
    tau0 = _hmac_blake2s(chaining_key, data)
    tau1 = _hmac_blake2s(tau0, b"\x01")
    tau2 = _hmac_blake2s(tau0, tau1 + b"\x02")
    return tau1, tau2


def kdf3(chaining_key: bytes, data: bytes) -> tuple[bytes, bytes, bytes]:
    """Three outputs: new chaining key, a hash contribution, and a cipher key."""
    tau0 = _hmac_blake2s(chaining_key, data)
    tau1 = _hmac_blake2s(tau0, b"\x01")
    tau2 = _hmac_blake2s(tau0, tau1 + b"\x02")
    tau3 = _hmac_blake2s(tau0, tau2 + b"\x03")
    return tau1, tau2, tau3


def dh(private: X25519PrivateKey, peer_public: bytes) -> bytes:
    try:
        return private.exchange(X25519PublicKey.from_public_bytes(peer_public))
    except ValueError as exc:
        raise NoiseError(f"invalid X25519 public key: {exc}") from exc


def aead_encrypt(key: bytes, counter: int, plaintext: bytes, aad: bytes) -> bytes:
    nonce = b"\x00\x00\x00\x00" + struct.pack("<Q", counter)
    return ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)


def aead_decrypt(key: bytes, counter: int, ciphertext: bytes, aad: bytes) -> bytes:
    nonce = b"\x00\x00\x00\x00" + struct.pack("<Q", counter)
    try:
        return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise NoiseError("AEAD authentication failed") from exc


def tai64n(now: float | None = None) -> bytes:
    """A 12-byte TAI64N timestamp.

    WireGuard uses this as a monotonic anti-replay token: a responder remembers
    the greatest timestamp seen from each peer and rejects anything not strictly
    greater, so a captured handshake initiation cannot be replayed later.

    TAI64 counts from 2^62 and, strictly, does not observe leap seconds. We feed
    it UTC, which means the value can be a couple of seconds off true TAI. That
    is irrelevant here: nothing compares this against an external clock, only
    against the previous value from the same peer.
    """
    t = time.time() if now is None else now
    seconds = (1 << 62) + int(t)
    nanos = int((t % 1) * 1_000_000_000)
    return struct.pack(">QI", seconds, nanos)


# --- Keys --------------------------------------------------------------------


@dataclass(slots=True)
class KeyPair:
    private: X25519PrivateKey
    public: bytes

    @classmethod
    def generate(cls) -> KeyPair:
        priv = X25519PrivateKey.generate()
        return cls(private=priv, public=public_bytes(priv))

    @classmethod
    def from_private_bytes(cls, raw: bytes) -> KeyPair:
        if len(raw) != KEY_LEN:
            raise NoiseError(f"private key must be {KEY_LEN} bytes, got {len(raw)}")
        priv = X25519PrivateKey.from_private_bytes(raw)
        return cls(private=priv, public=public_bytes(priv))


def public_bytes(private: X25519PrivateKey) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def private_bytes(private: X25519PrivateKey) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return private.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )


# --- Derived session keys ----------------------------------------------------


@dataclass(slots=True)
class TransportKeys:
    """The output of a completed handshake.

    Directional keys: what the initiator sends with, the responder receives with.
    Using one key per direction means a reflected packet cannot be decrypted by
    its own sender, which quietly removes a whole class of reflection attack.
    """

    send_key: bytes
    recv_key: bytes
    local_index: int
    remote_index: int
    established_at: float = field(default_factory=time.monotonic)
    is_initiator: bool = True


# --- Handshake state machine -------------------------------------------------


class Handshake:
    """One side of a Noise_IK exchange.

    A fresh instance is used per handshake attempt. Rekeying constructs a new
    one rather than resetting this one, so a failed rekey can never leave a
    half-mixed chaining key behind to corrupt a working session.
    """

    def __init__(
        self,
        static_keypair: KeyPair,
        peer_static_public: bytes,
        preshared_key: bytes = ZERO_KEY,
    ) -> None:
        if len(peer_static_public) != KEY_LEN:
            raise NoiseError(f"peer public key must be {KEY_LEN} bytes")
        if len(preshared_key) != KEY_LEN:
            raise NoiseError(f"preshared key must be {KEY_LEN} bytes")

        self.static = static_keypair
        self.peer_static_public = peer_static_public
        self.preshared_key = preshared_key

        self.chaining_key = b""
        self.hash = b""
        self.ephemeral: KeyPair | None = None
        self.peer_ephemeral_public = b""
        self.local_index = 0
        self.remote_index = 0
        self._initiator = False

    # --- shared ---

    def _mix_hash(self, data: bytes) -> None:
        self.hash = hash_(self.hash, data)

    def _init_state(self, responder_static_public: bytes) -> None:
        self.chaining_key = hash_(CONSTRUCTION)
        self.hash = hash_(hash_(self.chaining_key, IDENTIFIER), responder_static_public)

    @staticmethod
    def compute_mac1(responder_static_public: bytes, message_prefix: bytes) -> bytes:
        """mac1 proves the sender knows the responder's public key.

        Cheap to verify and cheap to reject, so a peer that has not been told our
        public key cannot make us do an X25519 operation at all.
        """
        return mac(hash_(LABEL_MAC1, responder_static_public), message_prefix)

    # --- initiator ---

    def create_initiation(self, sender_index: int | None = None) -> HandshakeInit:
        self._initiator = True
        self.local_index = sender_index if sender_index is not None else new_index()
        self._init_state(self.peer_static_public)

        self.ephemeral = KeyPair.generate()

        # e
        self.chaining_key = kdf1(self.chaining_key, self.ephemeral.public)
        self._mix_hash(self.ephemeral.public)

        # es -- encrypts our identity, so it is never sent in clear
        self.chaining_key, key = kdf2(
            self.chaining_key, dh(self.ephemeral.private, self.peer_static_public)
        )
        encrypted_static = aead_encrypt(key, 0, self.static.public, self.hash)
        self._mix_hash(encrypted_static)

        # ss -- authenticates us, and protects the replay timestamp
        self.chaining_key, key = kdf2(
            self.chaining_key, dh(self.static.private, self.peer_static_public)
        )
        encrypted_timestamp = aead_encrypt(key, 0, tai64n(), self.hash)
        self._mix_hash(encrypted_timestamp)

        msg = HandshakeInit(
            sender_index=self.local_index,
            ephemeral=self.ephemeral.public,
            encrypted_static=encrypted_static,
            encrypted_timestamp=encrypted_timestamp,
        )
        msg.mac1 = self.compute_mac1(self.peer_static_public, msg.mac1_input())
        return msg

    def consume_response(self, msg: HandshakeResponse) -> TransportKeys:
        if not self._initiator or self.ephemeral is None:
            raise NoiseError("consume_response called on a non-initiator handshake")
        if msg.receiver_index != self.local_index:
            raise NoiseError(
                f"response addressed to index {msg.receiver_index}, expected {self.local_index}"
            )

        if not hmac.compare_digest(
            msg.mac1, self.compute_mac1(self.static.public, msg.mac1_input())
        ):
            raise NoiseError("handshake response mac1 mismatch")

        self.peer_ephemeral_public = msg.ephemeral
        self.remote_index = msg.sender_index

        # e
        self.chaining_key = kdf1(self.chaining_key, msg.ephemeral)
        self._mix_hash(msg.ephemeral)
        # ee -- the forward-secret contribution
        self.chaining_key = kdf1(self.chaining_key, dh(self.ephemeral.private, msg.ephemeral))
        # se
        self.chaining_key = kdf1(self.chaining_key, dh(self.static.private, msg.ephemeral))
        # psk (all zeros unless configured -- WireGuard's own default)
        self.chaining_key, temp2, key = kdf3(self.chaining_key, self.preshared_key)
        self._mix_hash(temp2)

        # Decrypting an empty payload is pure key confirmation: it succeeds only
        # if the responder derived an identical transcript.
        aead_decrypt(key, 0, msg.encrypted_empty, self.hash)
        self._mix_hash(msg.encrypted_empty)

        send_key, recv_key = kdf2(self.chaining_key, b"")
        return TransportKeys(
            send_key=send_key,
            recv_key=recv_key,
            local_index=self.local_index,
            remote_index=self.remote_index,
            is_initiator=True,
        )

    # --- responder ---

    def consume_initiation(self, msg: HandshakeInit) -> tuple[bytes, bytes]:
        """Validate an initiation. Returns (initiator_static_public, timestamp)."""
        self._initiator = False

        if not hmac.compare_digest(
            msg.mac1, self.compute_mac1(self.static.public, msg.mac1_input())
        ):
            raise NoiseError("handshake initiation mac1 mismatch")

        self._init_state(self.static.public)

        # e
        self.chaining_key = kdf1(self.chaining_key, msg.ephemeral)
        self._mix_hash(msg.ephemeral)
        self.peer_ephemeral_public = msg.ephemeral
        self.remote_index = msg.sender_index

        # es
        self.chaining_key, key = kdf2(self.chaining_key, dh(self.static.private, msg.ephemeral))
        if len(msg.encrypted_static) != ENC_STATIC_LEN:
            raise NoiseError("encrypted_static has the wrong length")
        initiator_static = aead_decrypt(key, 0, msg.encrypted_static, self.hash)
        self._mix_hash(msg.encrypted_static)

        # The peer must be the one we were configured to talk to. WireGuard would
        # look this up in a peer table; with a single peer, comparing is enough.
        if not hmac.compare_digest(initiator_static, self.peer_static_public):
            raise NoiseError("initiator static key does not match the configured peer")

        # ss
        self.chaining_key, key = kdf2(
            self.chaining_key, dh(self.static.private, initiator_static)
        )
        if len(msg.encrypted_timestamp) != ENC_TIMESTAMP_LEN:
            raise NoiseError("encrypted_timestamp has the wrong length")
        timestamp = aead_decrypt(key, 0, msg.encrypted_timestamp, self.hash)
        self._mix_hash(msg.encrypted_timestamp)

        return initiator_static, timestamp

    def create_response(self, sender_index: int | None = None) -> tuple[HandshakeResponse, TransportKeys]:
        if self._initiator:
            raise NoiseError("create_response called on an initiator handshake")
        if not self.peer_ephemeral_public:
            raise NoiseError("create_response called before consume_initiation")

        self.local_index = sender_index if sender_index is not None else new_index()
        self.ephemeral = KeyPair.generate()

        # e
        self.chaining_key = kdf1(self.chaining_key, self.ephemeral.public)
        self._mix_hash(self.ephemeral.public)
        # ee
        self.chaining_key = kdf1(
            self.chaining_key, dh(self.ephemeral.private, self.peer_ephemeral_public)
        )
        # se
        self.chaining_key = kdf1(
            self.chaining_key, dh(self.ephemeral.private, self.peer_static_public)
        )
        # psk
        self.chaining_key, temp2, key = kdf3(self.chaining_key, self.preshared_key)
        self._mix_hash(temp2)

        encrypted_empty = aead_encrypt(key, 0, b"", self.hash)
        self._mix_hash(encrypted_empty)

        msg = HandshakeResponse(
            sender_index=self.local_index,
            receiver_index=self.remote_index,
            ephemeral=self.ephemeral.public,
            encrypted_empty=encrypted_empty,
        )
        msg.mac1 = self.compute_mac1(self.peer_static_public, msg.mac1_input())

        # The responder's send/recv are the mirror of the initiator's, which is
        # what makes the two sides agree without exchanging anything further.
        recv_key, send_key = kdf2(self.chaining_key, b"")
        keys = TransportKeys(
            send_key=send_key,
            recv_key=recv_key,
            local_index=self.local_index,
            remote_index=self.remote_index,
            is_initiator=False,
        )
        return msg, keys


def new_index() -> int:
    """A random 32-bit session index.

    Random rather than sequential so an observer cannot count sessions or guess
    the index of one it has not seen.
    """
    return secrets.randbits(32)


# --- Replay protection for handshake initiations -----------------------------


class TimestampGuard:
    """Rejects replayed handshake initiations.

    A captured initiation stays cryptographically valid forever, so without this
    an attacker could replay one to force repeated session setup. Requiring the
    TAI64N timestamp to be strictly greater than the last accepted one makes each
    initiation usable exactly once.
    """

    def __init__(self) -> None:
        self._greatest: bytes = b""

    def check(self, timestamp: bytes) -> None:
        if len(timestamp) != 12:
            raise NoiseError("malformed TAI64N timestamp")
        # Byte comparison works directly: TAI64N is big-endian and
        # lexicographically ordered by design.
        if self._greatest and timestamp <= self._greatest:
            raise NoiseError("replayed or out-of-order handshake initiation")
        self._greatest = timestamp

    def reset(self) -> None:
        self._greatest = b""


# --- Key files ---------------------------------------------------------------


def load_keypair(path: str) -> KeyPair:
    with open(path, "rb") as fh:
        raw = fh.read().strip()
    # Accept both raw 32 bytes and base64/hex text, so keys can be pasted into
    # compose files or generated by a shell script without a format argument.
    if len(raw) == KEY_LEN:
        return KeyPair.from_private_bytes(raw)
    return KeyPair.from_private_bytes(_decode_text_key(raw, path))


def load_public_key(path: str) -> bytes:
    with open(path, "rb") as fh:
        raw = fh.read().strip()
    if len(raw) == KEY_LEN:
        return raw
    return _decode_text_key(raw, path)


def _decode_text_key(raw: bytes, path: str) -> bytes:
    import base64
    import binascii

    text = raw.decode("ascii", errors="replace").strip()
    for decoder in (base64.b64decode, binascii.unhexlify):
        try:
            decoded = decoder(text)  # type: ignore[operator]
        except Exception:
            continue
        if len(decoded) == KEY_LEN:
            return decoded
    raise NoiseError(f"{path}: not a 32-byte key (raw, base64, or hex)")


def write_keypair(directory: str, name: str) -> KeyPair:
    """Generate a keypair and write <name>.key / <name>.pub with tight modes."""
    import base64

    kp = KeyPair.generate()
    os.makedirs(directory, exist_ok=True)
    priv_path = os.path.join(directory, f"{name}.key")
    pub_path = os.path.join(directory, f"{name}.pub")

    # Create the private key file with 0600 from the outset rather than
    # chmod-ing afterwards, which would leave a window where it is world-readable.
    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(base64.b64encode(private_bytes(kp.private)))
    with open(pub_path, "wb") as fh:
        fh.write(base64.b64encode(kp.public))
    return kp

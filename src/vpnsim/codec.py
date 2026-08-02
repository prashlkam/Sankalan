"""The encrypted codec: what actually happens between the TUN device and the wire.

This is where the handshake, the session table, and the wire format meet. It
implements the `Codec` protocol from datapath.py, so swapping it in for
`PassthroughCodec` converts the validated Phase 2 plumbing into an encrypted
tunnel without touching the event loop.

Role asymmetry: the side configured with a peer endpoint (the client) initiates
handshakes; the gateway only ever responds and learns its peer's address from
whichever endpoint an *authenticated* initiation arrives from. WireGuard lets
either side initiate, but with one client and one gateway that symmetry only
buys the possibility of two sides handshaking at each other simultaneously.

Every failure path here increments a named drop counter instead of raising. A
tunnel that dies on a malformed packet is a tunnel with a remote kill switch.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Iterable

from . import wire
from .noise import Handshake, KeyPair, NoiseError, TimestampGuard
from .session import (
    KEEPALIVE_TIMEOUT,
    REKEY_AFTER_TIME,
    REJECT_AFTER_TIME,
    REKEY_ATTEMPT_TIME,
    REKEY_TIMEOUT,
    Session,
    SessionTable,
)
from .transport import Endpoint
from .wire import (
    HandshakeInit,
    HandshakeResponse,
    ProbePayload,
    TransportMessage,
    WireFormatError,
)

log = logging.getLogger(__name__)


class CodecObserver:
    """Hooks for metrics and flow logging.

    Defined as a no-op base class rather than as optional callbacks so the codec
    can call into it unconditionally. Phase 7 and 8 subclass this; the codec
    itself never learns that Prometheus or SQLite exist.
    """

    def on_handshake(self, role: str, result: str) -> None: ...
    def on_session_established(self, session: Session) -> None: ...
    def on_rekey(self) -> None: ...
    def on_drop(self, reason: str) -> None: ...
    def on_rtt(self, seconds: float) -> None: ...
    def on_packet(self, packet: bytes, direction: str) -> None: ...


class NoiseCodec:
    """AEAD-encrypted encapsulation with WireGuard-style session management."""

    def __init__(
        self,
        static_keypair: KeyPair,
        peer_static_public: bytes,
        *,
        peer_endpoint: Endpoint | None = None,
        is_initiator: bool = True,
        rekey_after: float = REKEY_AFTER_TIME,
        reject_after: float = REJECT_AFTER_TIME,
        keepalive: float = KEEPALIVE_TIMEOUT,
        probe_interval: float = 5.0,
        observer: CodecObserver | None = None,
    ) -> None:
        self.static = static_keypair
        self.peer_static_public = peer_static_public
        self.peer_endpoint = peer_endpoint
        self.is_initiator = is_initiator
        self.rekey_after = rekey_after
        self.reject_after = reject_after
        self.keepalive = keepalive
        self.probe_interval = probe_interval
        self.observer = observer or CodecObserver()

        self.sessions = SessionTable()
        self._handshake: Handshake | None = None
        self._handshake_started_at = 0.0
        self._handshake_last_sent = 0.0
        self._timestamp_guard = TimestampGuard()

        # Datagrams produced while handling inbound traffic (handshake responses,
        # probe replies). `inbound` may only return inner packets, so these are
        # parked here and drained by the next tick -- which the event loop runs
        # in the same iteration, so nothing is delayed. Always appended to, never
        # reassigned: several datagrams can be handled in one select() batch.
        self._outbox: list[tuple[bytes, Endpoint]] = []

        self._probe_seq = 0
        self._probe_sent_at: dict[int, float] = {}
        self._last_probe_at = 0.0
        self.last_rtt: float | None = None

    # --- properties ---

    @property
    def established(self) -> bool:
        return self.sessions.current is not None

    # --- TUN -> wire ---

    def outbound(self, packet: bytes) -> Iterable[tuple[bytes, Endpoint]]:
        now = time.monotonic()
        session = self.sessions.current

        if session is None:
            # Nothing to encrypt with. Dropping is the honest choice: queueing
            # would deliver a stale packet seconds later, and TCP will retransmit
            # far more promptly than we could replay it.
            self.observer.on_drop("no_session")
            return self._begin_handshake(now)

        if session.is_expired(now, self.reject_after):
            self.observer.on_drop("session_expired")
            self.sessions.expire_stale(now, self.reject_after)
            return self._begin_handshake(now)

        datagram = self._seal(session, packet, now)
        if datagram is None or self.peer_endpoint is None:
            return ()
        self.observer.on_packet(packet, "tx")
        return ((datagram, self.peer_endpoint),)

    def _seal(
        self, session: Session, plaintext: bytes, now: float, msg_type: int = wire.MSG_TRANSPORT
    ) -> bytes | None:
        counter = session.next_counter()
        msg = TransportMessage(
            receiver_index=session.remote_index,
            counter=counter,
            ciphertext=b"",
            msg_type=msg_type,
        )
        try:
            from .noise import aead_encrypt

            # Empty associated data: the header is not authenticated, matching
            # WireGuard. The counter is bound in anyway because it *is* the
            # nonce, and receiver_index only selects a key -- a wrong one makes
            # decryption fail regardless.
            msg.ciphertext = aead_encrypt(session.keys.send_key, counter, plaintext, b"")
        except Exception:  # pragma: no cover - defensive
            log.exception("encryption failed")
            self.observer.on_drop("encrypt_error")
            return None
        session.record_sent(now)
        return msg.encode()

    # --- wire -> TUN ---

    def inbound(self, datagram: bytes, src: Endpoint) -> Iterable[bytes]:
        msg_type = wire.peek_message_type(datagram)

        if msg_type == wire.MSG_HANDSHAKE_INIT:
            return self._handle_initiation(datagram, src)
        if msg_type == wire.MSG_HANDSHAKE_RESP:
            return self._handle_response(datagram, src)
        if msg_type in (wire.MSG_TRANSPORT, wire.MSG_PROBE_REQ, wire.MSG_PROBE_RESP):
            return self._handle_transport(datagram, src)

        # Includes the reserved cookie-reply type, which we never emit and so
        # never expect to receive.
        self.observer.on_drop("unknown_type")
        raise WireFormatError(f"unhandled message type {msg_type}")

    def _handle_initiation(self, datagram: bytes, src: Endpoint) -> Iterable[bytes]:
        msg = HandshakeInit.decode(datagram)
        responder = Handshake(self.static, self.peer_static_public)
        try:
            _peer_static, timestamp = responder.consume_initiation(msg)
            # Only now, after the initiation authenticated, is the source
            # address trustworthy. Learning it before this point would let any
            # host on the underlay redirect the tunnel by spoofing one packet.
            self._timestamp_guard.check(timestamp)
            response, keys = responder.create_response()
        except NoiseError as exc:
            log.warning("rejecting handshake initiation from %s: %s", src, exc)
            self.observer.on_handshake("responder", "failed")
            self.observer.on_drop("handshake_rejected")
            return ()

        if self.peer_endpoint != src:
            log.info("peer endpoint set to %s:%d", *src)
            self.peer_endpoint = src

        had_session = self.sessions.current is not None
        self.sessions.install(Session(keys=keys))
        self.observer.on_handshake("responder", "ok")
        self.observer.on_session_established(self.sessions.current)  # type: ignore[arg-type]
        if had_session:
            self.observer.on_rekey()

        self._outbox.append((response.encode(), src))
        return ()

    def _handle_response(self, datagram: bytes, src: Endpoint) -> Iterable[bytes]:
        msg = HandshakeResponse.decode(datagram)
        if self._handshake is None:
            self.observer.on_drop("unsolicited_response")
            return ()
        try:
            keys = self._handshake.consume_response(msg)
        except NoiseError as exc:
            log.warning("rejecting handshake response from %s: %s", src, exc)
            self.observer.on_handshake("initiator", "failed")
            self.observer.on_drop("handshake_rejected")
            return ()

        had_session = self.sessions.current is not None
        self._handshake = None
        self.sessions.install(Session(keys=keys))
        self.observer.on_handshake("initiator", "ok")
        self.observer.on_session_established(self.sessions.current)  # type: ignore[arg-type]
        if had_session:
            self.observer.on_rekey()
        return ()

    def _handle_transport(self, datagram: bytes, src: Endpoint) -> Iterable[bytes]:
        msg = TransportMessage.decode(datagram)
        now = time.monotonic()

        session = self.sessions.lookup(msg.receiver_index)
        if session is None:
            self.observer.on_drop("no_session")
            return ()
        if session.is_expired(now, self.reject_after):
            self.observer.on_drop("session_expired")
            return ()

        from .noise import aead_decrypt

        try:
            plaintext = aead_decrypt(session.keys.recv_key, msg.counter, msg.ciphertext, b"")
        except NoiseError:
            self.observer.on_drop("decrypt_failure")
            return ()

        # Replay is checked *after* decryption succeeds. Checking first would let
        # an attacker poison the window with unauthenticated counters, denying
        # service to genuine packets that follow.
        if not session.replay.accept(msg.counter):
            self.observer.on_drop("replay")
            return ()

        session.record_received(now)

        if msg.msg_type == wire.MSG_PROBE_REQ:
            self._outbox.extend(self._answer_probe(session, plaintext, now, src))
            return ()
        if msg.msg_type == wire.MSG_PROBE_RESP:
            self._record_rtt(plaintext, now)
            return ()

        if not plaintext:
            return ()  # keepalive: liveness only, nothing to deliver

        self.observer.on_packet(plaintext, "rx")
        return (plaintext,)

    # --- probes (RTT measurement) ---

    def _answer_probe(
        self, session: Session, payload: bytes, now: float, src: Endpoint
    ) -> Iterable[tuple[bytes, Endpoint]]:
        try:
            probe = ProbePayload.decode(payload)
        except WireFormatError:
            self.observer.on_drop("malformed_probe")
            return ()
        # Echo the initiator's own timestamp back untouched, so RTT is computed
        # entirely on one clock and no time synchronisation is needed.
        sealed = self._seal(session, probe.encode(), now, msg_type=wire.MSG_PROBE_RESP)
        return ((sealed, src),) if sealed else ()

    def _record_rtt(self, payload: bytes, now: float) -> None:
        try:
            probe = ProbePayload.decode(payload)
        except WireFormatError:
            self.observer.on_drop("malformed_probe")
            return
        sent_at = self._probe_sent_at.pop(probe.seq, None)
        if sent_at is None:
            return
        self.last_rtt = now - sent_at
        self.observer.on_rtt(self.last_rtt)

    # --- timers ---

    def tick(self, now: float) -> Iterable[tuple[bytes, Endpoint]]:
        # Drain anything produced while handling inbound datagrams, so there is
        # exactly one place in the codec that hands datagrams to the transport.
        out: list[tuple[bytes, Endpoint]] = self._outbox
        self._outbox = []

        self.sessions.expire_stale(now, self.reject_after)
        session = self.sessions.current

        if self.is_initiator:
            if self._handshake is not None:
                # A handshake is in flight: retry on timeout and do nothing else.
                # Starting a second one concurrently would leave two sets of
                # ephemerals racing, and whichever response lost the race would
                # be discarded as unsolicited.
                if now - self._handshake_last_sent >= REKEY_TIMEOUT:
                    out.extend(self._retry_handshake(now))
            elif session is None:
                out.extend(self._begin_handshake(now))
            elif session.needs_rekey(now, self.rekey_after):
                log.info("session %08x due for rekey", session.local_index)
                out.extend(self._begin_handshake(now, rekey=True))

        if session is not None:
            if session.is_idle(now, self.keepalive):
                sealed = self._seal(session, b"", now)
                if sealed and self.peer_endpoint:
                    out.append((sealed, self.peer_endpoint))
            if self.is_initiator and now - self._last_probe_at >= self.probe_interval:
                out.extend(self._send_probe(session, now))

        return out

    def _begin_handshake(self, now: float, rekey: bool = False) -> list[tuple[bytes, Endpoint]]:
        if not self.is_initiator or self.peer_endpoint is None:
            return []
        if self._handshake is not None and now - self._handshake_started_at < REKEY_ATTEMPT_TIME:
            return []  # one already in flight

        self._handshake = Handshake(self.static, self.peer_static_public)
        self._handshake_started_at = now
        self._handshake_last_sent = now
        try:
            msg = self._handshake.create_initiation()
        except NoiseError as exc:
            log.error("could not create handshake initiation: %s", exc)
            self._handshake = None
            return []
        log.info("sending handshake initiation%s", " (rekey)" if rekey else "")
        return [(msg.encode(), self.peer_endpoint)]

    def _retry_handshake(self, now: float) -> list[tuple[bytes, Endpoint]]:
        if self._handshake is None or self.peer_endpoint is None:
            return []
        if now - self._handshake_started_at >= REKEY_ATTEMPT_TIME:
            log.warning("giving up on handshake after %.0fs", REKEY_ATTEMPT_TIME)
            self._handshake = None
            self.observer.on_handshake("initiator", "timeout")
            return []
        # Retry with a brand-new handshake rather than resending the old
        # initiation: its TAI64N timestamp would now be stale, and the peer's
        # own replay guard would correctly refuse it.
        self._handshake = Handshake(self.static, self.peer_static_public)
        self._handshake_last_sent = now
        try:
            msg = self._handshake.create_initiation()
        except NoiseError:
            self._handshake = None
            return []
        log.debug("retrying handshake initiation")
        return [(msg.encode(), self.peer_endpoint)]

    def _send_probe(self, session: Session, now: float) -> list[tuple[bytes, Endpoint]]:
        if self.peer_endpoint is None:
            return []
        self._last_probe_at = now
        self._probe_seq += 1
        seq = self._probe_seq
        payload = ProbePayload(seq=seq, send_ts_ns=time.monotonic_ns())
        sealed = self._seal(session, payload.encode(), now, msg_type=wire.MSG_PROBE_REQ)
        if sealed is None:
            return []
        self._probe_sent_at[seq] = now
        # Bound the outstanding-probe map. Unanswered probes mean the tunnel is
        # down, and stale entries would otherwise accumulate for as long as it
        # stays down.
        if len(self._probe_sent_at) > 64:
            for old in sorted(self._probe_sent_at)[:-32]:
                del self._probe_sent_at[old]
        return [(sealed, self.peer_endpoint)]

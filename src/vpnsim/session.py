"""Session state: replay protection, counters, and the rekey lifecycle.

Three problems are solved here, and all three are properties of the *data* path
rather than the handshake -- which is why they live alongside it rather than in a
later "hardening" pass. A tunnel without replay protection is not a tunnel with a
missing feature; it is a tunnel that is wrong.

1. Replay. UDP has no ordering guarantee, so a naive "counter must increase"
   check would drop legitimately reordered packets. RFC 6479's sliding bitmap
   accepts anything within a window that has not been seen before.

2. Nonce exhaustion. The counter is the AEAD nonce. Reusing one under a given key
   is catastrophic for ChaCha20-Poly1305, so sessions are retired long before the
   counter could wrap.

3. Rekey without loss. A new session must be usable before the old one is
   discarded, or every rekey drops the packets in flight across the changeover.
   Keeping the previous session alive for decryption solves it.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from enum import Enum

from .noise import TransportKeys

log = logging.getLogger(__name__)


# --- Timer constants ---------------------------------------------------------
#
# WireGuard's values. The configuration shortens REKEY_AFTER_TIME for demos so a
# rekey is observable within a minute, but the relationships between these must
# hold: rekeying has to begin well before rejection, or a session expires while
# its replacement is still being negotiated.

REKEY_AFTER_TIME = 120.0      # start a new handshake after this long
REJECT_AFTER_TIME = 180.0     # refuse to use a session older than this
REKEY_TIMEOUT = 5.0           # retry an unanswered handshake after this
REKEY_ATTEMPT_TIME = 90.0     # give up entirely after this
KEEPALIVE_TIMEOUT = 10.0      # send a keepalive after this much idle time

# 2^60 messages. Far below the 2^64 nonce space, leaving room to notice and
# rekey rather than discovering exhaustion at the cliff edge.
REKEY_AFTER_MESSAGES = 1 << 60
REJECT_AFTER_MESSAGES = (1 << 64) - (1 << 13) - 1


class SessionState(Enum):
    IDLE = "idle"
    HANDSHAKING = "handshaking"
    ESTABLISHED = "established"
    EXPIRED = "expired"


class ReplayWindow:
    """RFC 6479 sliding-window replay detection.

    A bitmap of recently seen counters, addressed modulo its own length, so
    advancing the window is a matter of zeroing the words that scrolled past
    rather than shifting the whole structure. Cost is O(1) per packet regardless
    of how far the counter jumps.

    Accepts: any counter above the window, and any counter inside it not already
    seen. Rejects: duplicates, and anything so old it has fallen out.
    """

    BITS_PER_WORD = 64
    WORDS = 32
    # One word is sacrificed as headroom so that advancing never has to
    # distinguish "wrapped exactly onto itself" from "scrolled a full lap".
    WINDOW_SIZE = WORDS * BITS_PER_WORD - BITS_PER_WORD  # 1984

    __slots__ = ("_bitmap", "_last", "_started")

    def __init__(self) -> None:
        self._bitmap = [0] * self.WORDS
        self._last = 0
        self._started = False

    def accept(self, counter: int) -> bool:
        """Record `counter` as seen. Returns False if it must be dropped."""
        if counter < 0 or counter >= REJECT_AFTER_MESSAGES:
            return False

        word_index = (counter // self.BITS_PER_WORD) % self.WORDS
        bit = 1 << (counter % self.BITS_PER_WORD)

        if not self._started:
            self._started = True
            self._last = counter
            self._bitmap[word_index] = bit
            return True

        if counter > self._last:
            # Scrolled forward: clear the words the window moved across, so
            # stale bits from a previous lap cannot masquerade as recent ones.
            current_word = counter // self.BITS_PER_WORD
            last_word = self._last // self.BITS_PER_WORD
            for i in range(1, min(current_word - last_word, self.WORDS) + 1):
                self._bitmap[(last_word + i) % self.WORDS] = 0
            self._last = counter
            self._bitmap[word_index] |= bit
            return True

        # At or below the high-water mark.
        if self._last - counter >= self.WINDOW_SIZE:
            return False  # too old to judge; treat as a replay
        if self._bitmap[word_index] & bit:
            return False  # already seen
        self._bitmap[word_index] |= bit
        return True

    @property
    def highest(self) -> int:
        return self._last if self._started else -1


@dataclass
class Session:
    """One established set of transport keys and its counters."""

    keys: TransportKeys
    created_at: float = field(default_factory=time.monotonic)
    send_counter: int = 0
    packets_sent: int = 0
    packets_received: int = 0
    last_sent_at: float = 0.0
    last_received_at: float = 0.0
    replay: ReplayWindow = field(default_factory=ReplayWindow)

    @property
    def local_index(self) -> int:
        return self.keys.local_index

    @property
    def remote_index(self) -> int:
        return self.keys.remote_index

    def next_counter(self) -> int:
        """Allocate the next nonce counter.

        Never reuses a value within a session. The caller must check
        `needs_rekey` -- this deliberately does not silently wrap.
        """
        counter = self.send_counter
        self.send_counter += 1
        return counter

    def age(self, now: float | None = None) -> float:
        return (now if now is not None else time.monotonic()) - self.created_at

    def needs_rekey(self, now: float, rekey_after: float = REKEY_AFTER_TIME) -> bool:
        return self.age(now) >= rekey_after or self.send_counter >= REKEY_AFTER_MESSAGES

    def is_expired(self, now: float, reject_after: float = REJECT_AFTER_TIME) -> bool:
        """A session past this point must not be used, even to decrypt."""
        return self.age(now) >= reject_after or self.send_counter >= REJECT_AFTER_MESSAGES

    def is_idle(self, now: float, keepalive: float = KEEPALIVE_TIMEOUT) -> bool:
        reference = max(self.last_sent_at, self.created_at)
        return now - reference >= keepalive

    def record_sent(self, now: float) -> None:
        self.packets_sent += 1
        self.last_sent_at = now

    def record_received(self, now: float) -> None:
        self.packets_received += 1
        self.last_received_at = now


class SessionTable:
    """Holds the current session and, briefly, the one it replaced.

    Keeping the previous session for *decryption only* is what makes a rekey
    lossless. Packets the peer sent under the old keys just before the changeover
    are still in flight; without this they would arrive after the switch and be
    dropped as undecryptable. Sending always uses the current session, so the old
    keys retire naturally rather than lingering.

    Indexing by local session index -- rather than by peer address -- means a
    peer whose source port changes mid-session is still recognised, and it is
    what a multi-client gateway would extend for free.
    """

    def __init__(self) -> None:
        self.current: Session | None = None
        self.previous: Session | None = None
        self._by_index: dict[int, Session] = {}

    def install(self, session: Session) -> None:
        if self.previous is not None:
            self._by_index.pop(self.previous.local_index, None)
        self.previous = self.current
        self.current = session
        self._by_index[session.local_index] = session
        log.info(
            "session %08x established (previous: %s)",
            session.local_index,
            f"{self.previous.local_index:08x}" if self.previous else "none",
        )

    def lookup(self, local_index: int) -> Session | None:
        return self._by_index.get(local_index)

    def expire_stale(self, now: float, reject_after: float = REJECT_AFTER_TIME) -> None:
        if self.previous is not None and self.previous.is_expired(now, reject_after):
            log.debug("retiring previous session %08x", self.previous.local_index)
            self._by_index.pop(self.previous.local_index, None)
            self.previous = None
        if self.current is not None and self.current.is_expired(now, reject_after):
            log.warning("current session %08x expired", self.current.local_index)
            self._by_index.pop(self.current.local_index, None)
            self.current = None

    def clear(self) -> None:
        self.current = None
        self.previous = None
        self._by_index.clear()

    @property
    def active_count(self) -> int:
        return sum(1 for s in (self.current, self.previous) if s is not None)

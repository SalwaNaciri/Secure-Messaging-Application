"""Recipient-side replay and ordering protection (issue #41).

The relay server is not trusted (it can replay, drop or reorder messages), so
the **recipient client** decides whether an envelope is fresh. Rules, from
``docs/envelope-spec.md`` section 6:

1. ``message_id`` must never have been accepted before (duplicate / replay);
2. ``counter`` must be strictly greater than the last accepted counter from
   the same ``sender_id`` (stale or out-of-order message). Gaps are allowed:
   a lost message must not block the conversation;
3. ``timestamp`` (Unix milliseconds) must be within ``window_ms`` of the
   recipient's clock, in the past or the future (default ±300 000 ms).

These fields are bound in the AES-GCM AAD and the Ed25519 signature, so an
attacker cannot change them without the message failing verification. Call
:meth:`ReplayGuard.accept` **only after** the signature and decryption checks
have succeeded, otherwise a forged envelope could advance the counter.

State (last counter per sender, recent message IDs) can be persisted to a JSON
file so that a replay is still rejected after the client restarts. A corrupt
state file raises instead of silently resetting, which would re-open replays.
"""

import json
import os
import tempfile
import time
from collections import deque
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from securechat.keystore import DEFAULT_KEYSTORE_DIRNAME

DEFAULT_WINDOW_MS = 300_000
DEFAULT_MAX_SEEN_IDS = 10_000
STATE_VERSION = 1
DEFAULT_REPLAY_FILENAME = "replay.json"

# Client-local rejection code from docs/API_CONTRACT.md, section 4.
REPLAYED_MESSAGE = "replayed_message"


class ReplayError(Exception):
    """An envelope was rejected as a replay, out of order or outside the time window."""

    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(f"{REPLAYED_MESSAGE} ({reason}): {detail}")
        self.code = REPLAYED_MESSAGE
        self.reason = reason
        self.detail = detail


class ReplayStateError(Exception):
    """The persisted replay state is unreadable; refusing to continue without it."""


def _field(envelope: Any, name: str) -> Any:
    if isinstance(envelope, Mapping):
        return envelope[name]
    return getattr(envelope, name)


def _now_ms() -> int:
    return time.time_ns() // 1_000_000


def default_replay_path(home: Path | None = None) -> Path:
    """Return the default per-user persisted replay-state path."""
    base = Path.home() if home is None else Path(home)
    return base / DEFAULT_KEYSTORE_DIRNAME / DEFAULT_REPLAY_FILENAME


class ReplayGuard:
    """Tracks accepted envelopes for one recipient and rejects replays.

    ``clock`` returns the current time in Unix milliseconds (injectable for tests).
    The set of remembered message IDs is bounded by ``max_seen_ids``; an evicted
    ID is still protected by the per-sender counter, which only moves forward.
    """

    def __init__(
        self,
        *,
        window_ms: int = DEFAULT_WINDOW_MS,
        clock: Callable[[], int] = _now_ms,
        state_path: str | Path | None = None,
        max_seen_ids: int = DEFAULT_MAX_SEEN_IDS,
    ) -> None:
        if window_ms <= 0:
            raise ValueError("window_ms must be positive")
        self.window_ms = window_ms
        self._clock = clock
        self._state_path = Path(state_path) if state_path is not None else None
        self._last_counter: dict[str, int] = {}
        self._seen_order: deque[str] = deque(maxlen=max_seen_ids)
        self._seen: set[str] = set()
        if self._state_path is not None and self._state_path.exists():
            self._load()

    # -- checks -------------------------------------------------------------

    def check(self, envelope: Any) -> None:
        """Raise :class:`ReplayError` if the envelope must be rejected. Never mutates state."""
        sender_id = str(_field(envelope, "sender_id"))
        message_id = str(_field(envelope, "message_id"))
        counter = int(_field(envelope, "counter"))
        timestamp = int(_field(envelope, "timestamp"))

        if message_id in self._seen:
            raise ReplayError("duplicate_message_id", f"message {message_id} already accepted")

        last = self._last_counter.get(sender_id)
        if last is not None and counter <= last:
            raise ReplayError(
                "counter_not_increasing",
                f"counter {counter} from {sender_id} is not greater than {last}",
            )

        now = self._clock()
        if timestamp < now - self.window_ms:
            raise ReplayError(
                "timestamp_too_old",
                f"timestamp is {now - timestamp} ms old (window {self.window_ms})",
            )
        if timestamp > now + self.window_ms:
            raise ReplayError(
                "timestamp_in_future",
                f"timestamp is {timestamp - now} ms in the future (window {self.window_ms})",
            )

    def accept(self, envelope: Any) -> None:
        """Check the envelope, then record it as accepted (and persist the state)."""
        self.check(envelope)
        sender_id = str(_field(envelope, "sender_id"))
        message_id = str(_field(envelope, "message_id"))
        self._last_counter[sender_id] = int(_field(envelope, "counter"))
        if len(self._seen_order) == self._seen_order.maxlen:
            self._seen.discard(self._seen_order[0])
        self._seen_order.append(message_id)
        self._seen.add(message_id)
        if self._state_path is not None:
            self._save()

    def last_counter(self, sender_id: str) -> int | None:
        return self._last_counter.get(sender_id)

    # -- persistence --------------------------------------------------------

    def _save(self) -> None:
        assert self._state_path is not None
        state = {
            "version": STATE_VERSION,
            "last_counter": self._last_counter,
            "seen_message_ids": list(self._seen_order),
        }
        self._state_path.parent.mkdir(parents=True, exist_ok=True)
        # Write to a temporary file then rename, so a crash never leaves a
        # half-written state that would have to be discarded.
        fd, tmp = tempfile.mkstemp(dir=self._state_path.parent, prefix=".replay-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(state, handle)
            os.replace(tmp, self._state_path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    def _load(self) -> None:
        assert self._state_path is not None
        try:
            state = json.loads(self._state_path.read_text(encoding="utf-8"))
            if state.get("version") != STATE_VERSION:
                raise ValueError(f"unsupported state version {state.get('version')!r}")
            counters = {str(k): int(v) for k, v in state["last_counter"].items()}
            seen = [str(m) for m in state["seen_message_ids"]]
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            raise ReplayStateError(f"cannot read replay state {self._state_path}: {exc}") from exc
        self._last_counter = counters
        self._seen_order.extend(seen)
        self._seen = set(self._seen_order)

"""Persistent outbound per-conversation message counters.

Counters are keyed by ``(server, sender, recipient)`` and advance strictly.
The next value is persisted before a send so a client restart cannot reuse a
counter for a new envelope.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from securechat.keystore import DEFAULT_KEYSTORE_DIRNAME
from securechat.protocol.envelope import MAX_COUNTER

COUNTER_SCHEMA_VERSION = 1
DEFAULT_COUNTER_FILENAME = "counters.json"
MAX_COUNTER_STORE_BYTES = 1024 * 1024

_USER_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


class CounterError(ValueError):
    """Base class for outbound counter-store errors."""


class CounterValidationError(CounterError):
    """Raised when counter data or persisted JSON is invalid."""


def default_counter_path(home: Path | None = None) -> Path:
    """Return the default per-user outbound-counter store path."""
    base = Path.home() if home is None else Path(home)
    return base / DEFAULT_KEYSTORE_DIRNAME / DEFAULT_COUNTER_FILENAME


def _validate_server(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise CounterValidationError("server must be a non-empty URL")
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise CounterValidationError("server must be an http(s) URL")
    if parsed.username is not None or parsed.password is not None:
        raise CounterValidationError("server URL must not contain credentials")
    if parsed.query or parsed.fragment:
        raise CounterValidationError("server URL must not contain a query or fragment")
    return value.rstrip("/")


def _validate_user(value: object, field: str) -> str:
    if not isinstance(value, str) or _USER_RE.fullmatch(value) is None:
        raise CounterValidationError(f"{field} must match [A-Za-z0-9_.-]{{1,64}}")
    return value


def _validate_counter(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise CounterValidationError("counter must be an integer")
    if not 0 <= value <= MAX_COUNTER:
        raise CounterValidationError(f"counter must be between 0 and {MAX_COUNTER}")
    return value


def _canonical_json(value: Any) -> str:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise CounterValidationError("counter store is not canonical-JSON serializable") from exc


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise CounterValidationError(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> object:
    raise CounterValidationError(f"invalid JSON constant: {value}")


class CounterStore:
    """In-memory outbound counters keyed by ``(server, sender, recipient)``."""

    def __init__(self, counters: Mapping[tuple[str, str, str], int] | None = None) -> None:
        self._counters: dict[tuple[str, str, str], int] = {}
        if counters is not None:
            if not isinstance(counters, Mapping):
                raise CounterValidationError("counters must be a mapping")
            for key, value in counters.items():
                if not isinstance(key, tuple) or len(key) != 3:
                    raise CounterValidationError(
                        "counter keys must be (server, sender, recipient)"
                    )
                server, sender, recipient = key
                normalized = (
                    _validate_server(server),
                    _validate_user(sender, "sender"),
                    _validate_user(recipient, "recipient"),
                )
                if normalized in self._counters:
                    raise CounterValidationError("duplicate counter entry")
                self._counters[normalized] = _validate_counter(value)

    def __len__(self) -> int:
        return len(self._counters)

    def get(self, server: str, sender: str, recipient: str) -> int | None:
        """Return the last allocated counter, or None if none was allocated."""
        key = (
            _validate_server(server),
            _validate_user(sender, "sender"),
            _validate_user(recipient, "recipient"),
        )
        return self._counters.get(key)

    def next(self, server: str, sender: str, recipient: str) -> int:
        """Allocate the next strictly increasing counter for a conversation."""
        key = (
            _validate_server(server),
            _validate_user(sender, "sender"),
            _validate_user(recipient, "recipient"),
        )
        current = self._counters.get(key, -1)
        if current >= MAX_COUNTER:
            raise CounterError("message counter exhausted for this conversation")
        value = current + 1
        self._counters[key] = value
        return value

    def to_dict(self) -> dict[str, object]:
        entries = []
        for server, sender, recipient in sorted(self._counters):
            entries.append(
                {
                    "server": server,
                    "sender": sender,
                    "recipient": recipient,
                    "counter": self._counters[(server, sender, recipient)],
                }
            )
        return {"schema_version": COUNTER_SCHEMA_VERSION, "counters": entries}

    def to_json(self) -> str:
        return _canonical_json(self.to_dict())

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> CounterStore:
        if not isinstance(data, Mapping):
            raise CounterValidationError("counter store must be a JSON object")
        if set(data.keys()) != {"schema_version", "counters"}:
            raise CounterValidationError(
                "counter store must have exactly schema_version and counters"
            )
        version = data["schema_version"]
        if isinstance(version, bool) or not isinstance(version, int):
            raise CounterValidationError("schema_version must be an integer")
        if version != COUNTER_SCHEMA_VERSION:
            raise CounterValidationError(f"schema_version must be {COUNTER_SCHEMA_VERSION}")
        raw_counters = data["counters"]
        if not isinstance(raw_counters, list):
            raise CounterValidationError("counters must be a JSON array")
        counters: dict[tuple[str, str, str], int] = {}
        expected = {"server", "sender", "recipient", "counter"}
        for raw_entry in raw_counters:
            if not isinstance(raw_entry, Mapping) or set(raw_entry.keys()) != expected:
                raise CounterValidationError(
                    "counter entry must have exactly server, sender, recipient, counter"
                )
            server = _validate_server(raw_entry["server"])
            sender = _validate_user(raw_entry["sender"], "sender")
            recipient = _validate_user(raw_entry["recipient"], "recipient")
            key = (server, sender, recipient)
            if key in counters:
                raise CounterValidationError("duplicate counter entry")
            counters[key] = _validate_counter(raw_entry["counter"])
        return cls(counters)

    @classmethod
    def from_json(cls, raw: str | bytes) -> CounterStore:
        if isinstance(raw, bytes):
            try:
                raw = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise CounterValidationError("counter store is not valid UTF-8") from exc
        if not isinstance(raw, str):
            raise CounterValidationError("counter store JSON must be str or bytes")
        try:
            parsed = json.loads(
                raw,
                object_pairs_hook=_reject_duplicate_keys,
                parse_constant=_reject_json_constant,
            )
        except json.JSONDecodeError as exc:
            raise CounterValidationError("counter store is not valid JSON") from exc
        if not isinstance(parsed, Mapping):
            raise CounterValidationError("counter store must be a JSON object")
        return cls.from_dict(parsed)

    @classmethod
    def load(cls, path: Path | str) -> CounterStore:
        """Load a strict counter store; a missing file is treated as empty."""
        source = Path(path).expanduser()
        try:
            data = source.read_bytes()
        except FileNotFoundError:
            return cls()
        if len(data) > MAX_COUNTER_STORE_BYTES:
            raise CounterValidationError("counter store file exceeds maximum size")
        return cls.from_json(data)

    def save(self, path: Path | str) -> Path:
        """Atomically write the canonical counter-store JSON to disk."""
        target = Path(path).expanduser()
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = self.to_json()
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{target.name}.",
            suffix=".tmp",
            dir=target.parent,
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, target)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise
        return target


__all__ = [
    "COUNTER_SCHEMA_VERSION",
    "DEFAULT_COUNTER_FILENAME",
    "MAX_COUNTER_STORE_BYTES",
    "CounterError",
    "CounterStore",
    "CounterValidationError",
    "default_counter_path",
]

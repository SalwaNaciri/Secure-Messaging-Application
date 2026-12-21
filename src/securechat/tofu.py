"""Strict persistent Trust-On-First-Use (TOFU) fingerprint store (Issue #14).

The store pins the first-seen peer fingerprint and both key IDs. A matching
subsequent lookup succeeds; a different key set raises ``TofuMismatchError``
without changing the pinned record. Updating a pin requires an explicit
``reset()`` followed by a new first-use check, or an explicit ``repin()``.
Only public fingerprints and key IDs are stored; private keys never appear.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

from securechat.fingerprints import PeerPublicKeys, compute_fingerprint
from securechat.keystore import DEFAULT_KEYSTORE_DIRNAME

TOFU_SCHEMA_VERSION = 1
DEFAULT_TOFU_DIRNAME = DEFAULT_KEYSTORE_DIRNAME
DEFAULT_TOFU_FILENAME = "tofu.json"
MAX_TOFU_STORE_BYTES = 1024 * 1024

_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_KEY_ID_RE = re.compile(r"^[0-9a-f]{64}$")
_FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")


class TofuError(ValueError):
    """Base class for TOFU store errors."""


class TofuValidationError(TofuError):
    """Raised when TOFU store input or persisted JSON is invalid."""


class TofuMismatchError(TofuError):
    """Raised when presented keys do not match the pinned TOFU fingerprint."""

    def __init__(
        self,
        *,
        username: str,
        expected_fingerprint: str,
        actual_fingerprint: str,
    ) -> None:
        self.username = username
        self.expected_fingerprint = expected_fingerprint
        self.actual_fingerprint = actual_fingerprint
        super().__init__(
            f"TOFU key change rejected for {username}: "
            f"pinned fingerprint {expected_fingerprint} does not match "
            f"presented fingerprint {actual_fingerprint}"
        )


def default_tofu_path(home: Path | None = None) -> Path:
    """Return the default per-user TOFU store path."""
    base = Path.home() if home is None else Path(home)
    return base / DEFAULT_TOFU_DIRNAME / DEFAULT_TOFU_FILENAME


def _validate_username(value: object, field: str = "username") -> str:
    if not isinstance(value, str) or _USERNAME_RE.fullmatch(value) is None:
        raise TofuValidationError(f"{field} must match [A-Za-z0-9_.-]{{1,64}}")
    return value


def _validate_key_id(value: object, field: str) -> str:
    if not isinstance(value, str) or _KEY_ID_RE.fullmatch(value) is None:
        raise TofuValidationError(f"{field} must be 64 lowercase hex characters")
    return value


def _validate_fingerprint(value: object, field: str = "fingerprint") -> str:
    if not isinstance(value, str) or _FINGERPRINT_RE.fullmatch(value) is None:
        raise TofuValidationError(f"{field} must be 64 lowercase hex characters")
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
        raise TofuValidationError("TOFU store is not canonical-JSON serializable") from exc


def _require_exact_keys(
    data: Mapping[str, object],
    expected: tuple[str, ...],
    label: str,
) -> None:
    if not isinstance(data, Mapping):
        raise TofuValidationError(f"{label} must be a JSON object")
    keys = set(data.keys())
    expected_set = set(expected)
    missing = expected_set - keys
    extra = keys - expected_set
    if missing or extra:
        parts: list[str] = []
        if missing:
            parts.append("missing fields: " + ", ".join(sorted(missing)))
        if extra:
            parts.append("unexpected fields: " + ", ".join(sorted(map(str, extra))))
        raise TofuValidationError(f"{label}: " + "; ".join(parts))


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise TofuValidationError(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> object:
    raise TofuValidationError(f"invalid JSON constant: {value}")


@dataclass(frozen=True, slots=True)
class TofuRecord:
    """Pinned public fingerprint and key IDs for one peer."""

    username: str
    fingerprint: str
    rsa_key_id: str
    ed25519_key_id: str

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        _validate_username(self.username)
        _validate_fingerprint(self.fingerprint)
        _validate_key_id(self.rsa_key_id, "rsa_key_id")
        _validate_key_id(self.ed25519_key_id, "ed25519_key_id")

    def to_dict(self) -> dict[str, str]:
        return {
            "username": self.username,
            "fingerprint": self.fingerprint,
            "rsa_key_id": self.rsa_key_id,
            "ed25519_key_id": self.ed25519_key_id,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> TofuRecord:
        expected = ("username", "fingerprint", "rsa_key_id", "ed25519_key_id")
        _require_exact_keys(data, expected, "contact")
        return cls(**{field: data[field] for field in expected})  # type: ignore[arg-type]

    @classmethod
    def from_peer_keys(cls, peer_keys: PeerPublicKeys) -> TofuRecord:
        if not isinstance(peer_keys, PeerPublicKeys):
            raise TofuValidationError("peer_keys must be PeerPublicKeys")
        return cls(
            username=peer_keys.username,
            fingerprint=compute_fingerprint(peer_keys),
            rsa_key_id=peer_keys.rsa_key_id,
            ed25519_key_id=peer_keys.ed25519_key_id,
        )


@dataclass(frozen=True, slots=True)
class TofuCheckResult:
    """Result of a TOFU check: a new pin or a matching existing pin."""

    record: TofuRecord
    first_use: bool

    def __post_init__(self) -> None:
        if not isinstance(self.record, TofuRecord):
            raise TofuValidationError("record must be a TofuRecord")
        if not isinstance(self.first_use, bool):
            raise TofuValidationError("first_use must be a boolean")

    @property
    def username(self) -> str:
        return self.record.username

    @property
    def fingerprint(self) -> str:
        return self.record.fingerprint

    @property
    def status(self) -> str:
        return "first_use" if self.first_use else "matched"


class TofuStore:
    """In-memory TOFU pins with strict JSON load/save helpers."""

    def __init__(self, records: Mapping[str, TofuRecord] | None = None) -> None:
        self._records: dict[str, TofuRecord] = {}
        if records is not None:
            if not isinstance(records, Mapping):
                raise TofuValidationError("records must be a mapping")
            for username, record in records.items():
                _validate_username(username, "contact username")
                if not isinstance(record, TofuRecord):
                    raise TofuValidationError("records must contain TofuRecord values")
                if record.username != username:
                    raise TofuValidationError(
                        f"contact {username!r} key does not match record username"
                    )
                self._records[username] = record

    @property
    def records(self) -> Mapping[str, TofuRecord]:
        return MappingProxyType(self._records)

    def __len__(self) -> int:
        return len(self._records)

    def get(self, username: str) -> TofuRecord | None:
        _validate_username(username)
        return self._records.get(username)

    def check(self, peer_keys: PeerPublicKeys) -> TofuCheckResult:
        """Pin on first use, verify on subsequent use, reject key changes."""
        record = TofuRecord.from_peer_keys(peer_keys)
        existing = self._records.get(record.username)
        if existing is None:
            self._records[record.username] = record
            return TofuCheckResult(record=record, first_use=True)
        if existing != record:
            raise TofuMismatchError(
                username=record.username,
                expected_fingerprint=existing.fingerprint,
                actual_fingerprint=record.fingerprint,
            )
        return TofuCheckResult(record=existing, first_use=False)

    def verify(self, peer_keys: PeerPublicKeys) -> TofuCheckResult:
        return self.check(peer_keys)

    def reset(self, username: str) -> TofuRecord | None:
        """Explicitly remove a pin so the next check can record a new key."""
        _validate_username(username)
        return self._records.pop(username, None)

    def repin(self, peer_keys: PeerPublicKeys) -> TofuRecord:
        """Explicitly replace or create a pin with the presented peer keys."""
        record = TofuRecord.from_peer_keys(peer_keys)
        self._records[record.username] = record
        return record

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": TOFU_SCHEMA_VERSION,
            "contacts": {
                username: self._records[username].to_dict() for username in sorted(self._records)
            },
        }

    def to_json(self) -> str:
        return _canonical_json(self.to_dict())

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> TofuStore:
        if not isinstance(data, Mapping):
            raise TofuValidationError("TOFU store must be a JSON object")
        _require_exact_keys(data, ("schema_version", "contacts"), "TOFU store")
        version = data["schema_version"]
        if isinstance(version, bool) or not isinstance(version, int):
            raise TofuValidationError("schema_version must be an integer")
        if version != TOFU_SCHEMA_VERSION:
            raise TofuValidationError(f"schema_version must be {TOFU_SCHEMA_VERSION}")
        raw_contacts = data["contacts"]
        if not isinstance(raw_contacts, Mapping):
            raise TofuValidationError("contacts must be a JSON object")
        records: dict[str, TofuRecord] = {}
        for username, raw_record in raw_contacts.items():
            _validate_username(username, "contact username")
            if not isinstance(raw_record, Mapping):
                raise TofuValidationError(f"contact {username!r} must be a JSON object")
            record = TofuRecord.from_dict(raw_record)
            if record.username != username:
                raise TofuValidationError(
                    f"contact {username!r} key does not match record username"
                )
            records[username] = record
        return cls(records)

    @classmethod
    def from_json(cls, raw: str | bytes) -> TofuStore:
        if isinstance(raw, bytes):
            try:
                raw = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise TofuValidationError("TOFU store is not valid UTF-8") from exc
        if not isinstance(raw, str):
            raise TofuValidationError("TOFU store JSON must be str or bytes")
        try:
            parsed = json.loads(
                raw,
                object_pairs_hook=_reject_duplicate_keys,
                parse_constant=_reject_json_constant,
            )
        except json.JSONDecodeError as exc:
            raise TofuValidationError("TOFU store is not valid JSON") from exc
        if not isinstance(parsed, Mapping):
            raise TofuValidationError("TOFU store must be a JSON object")
        return cls.from_dict(parsed)

    @classmethod
    def load(cls, path: Path | str) -> TofuStore:
        """Load a strict TOFU store; a missing file is treated as empty."""
        source = Path(path).expanduser()
        try:
            data = source.read_bytes()
        except FileNotFoundError:
            return cls()
        if len(data) > MAX_TOFU_STORE_BYTES:
            raise TofuValidationError("TOFU store file exceeds maximum size")
        return cls.from_json(data)

    def save(self, path: Path | str) -> Path:
        """Atomically write the canonical TOFU store JSON to disk."""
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
    "DEFAULT_TOFU_DIRNAME",
    "DEFAULT_TOFU_FILENAME",
    "MAX_TOFU_STORE_BYTES",
    "TOFU_SCHEMA_VERSION",
    "TofuCheckResult",
    "TofuError",
    "TofuMismatchError",
    "TofuRecord",
    "TofuStore",
    "TofuValidationError",
    "default_tofu_path",
]

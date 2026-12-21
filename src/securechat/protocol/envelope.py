"""Message envelope model and deterministic canonical serialization.

This module defines the wire representation and the exact byte strings that the
AES-GCM AAD and Ed25519 signature cover. Cryptographic operations themselves
live in the crypto modules and use vetted libraries only.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

PROTOCOL_VERSION = 1
MAX_COUNTER = 2**63 - 1
MAX_TIMESTAMP = 2**53 - 1

NONCE_SIZE = 12
WRAPPED_KEY_SIZE = 384
TAG_SIZE = 16
SIGNATURE_SIZE = 64

ENVELOPE_FIELDS: tuple[str, ...] = (
    "version",
    "sender_id",
    "recipient_id",
    "message_id",
    "counter",
    "timestamp",
    "nonce",
    "wrapped_key",
    "ciphertext",
    "tag",
    "signature",
    "sender_key_id",
    "recipient_key_id",
)

SIGNED_FIELD_NAMES: tuple[str, ...] = tuple(
    field for field in ENVELOPE_FIELDS if field != "signature"
)

AAD_FIELD_NAMES: tuple[str, ...] = (
    "sender_id",
    "recipient_id",
    "message_id",
    "counter",
    "timestamp",
)

CIPHERTEXT_FIELD_NAMES: tuple[str, ...] = (
    "version",
    "nonce",
    "wrapped_key",
    "ciphertext",
    "tag",
)

_USER_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_KEY_ID_RE = re.compile(r"^[0-9a-f]{64}$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]*$")


class EnvelopeValidationError(ValueError):
    """Raised when an envelope or one of its fields violates the protocol."""


def encode_b64url(data: bytes) -> str:
    """Encode bytes as unpadded base64url."""
    if not isinstance(data, bytes):
        raise EnvelopeValidationError("base64url input must be bytes")
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def decode_b64url(value: str, *, field: str = "value") -> bytes:
    """Decode canonical unpadded base64url, rejecting padding and bad bytes."""
    if not isinstance(value, str) or _B64URL_RE.fullmatch(value) is None:
        raise EnvelopeValidationError(f"{field} must be unpadded base64url")
    padding = "=" * (-len(value) % 4)
    try:
        decoded = base64.urlsafe_b64decode(value + padding)
    except (binascii.Error, ValueError) as exc:
        raise EnvelopeValidationError(f"{field} is not valid base64url") from exc
    if encode_b64url(decoded) != value:
        raise EnvelopeValidationError(f"{field} is not canonical base64url")
    return decoded


def canonical_json(value: Any) -> str:
    """Return deterministic JSON: sorted keys, no whitespace, UTF-8 safe."""
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise EnvelopeValidationError("value is not canonical-JSON serializable") from exc


def canonical_json_bytes(value: Any) -> bytes:
    """Return canonical JSON encoded as UTF-8 without BOM or trailing newline."""
    return canonical_json(value).encode("utf-8")


def key_id_from_spki_der(spki_der: bytes) -> str:
    """Derive a key ID: lowercase hex SHA-256 of DER SubjectPublicKeyInfo."""
    if not isinstance(spki_der, (bytes, bytearray)) or len(spki_der) == 0:
        raise EnvelopeValidationError("SPKI DER must be non-empty bytes")
    return hashlib.sha256(bytes(spki_der)).hexdigest()


def _require_int(value: object, field: str, *, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise EnvelopeValidationError(f"{field} must be an integer")
    if not minimum <= value <= maximum:
        raise EnvelopeValidationError(f"{field} must be between {minimum} and {maximum}")
    return value


def _validate_user_id(value: object, field: str) -> str:
    if not isinstance(value, str) or _USER_ID_RE.fullmatch(value) is None:
        raise EnvelopeValidationError(f"{field} must match [A-Za-z0-9_.-]{{1,64}}")
    return value


def _validate_message_id(value: object) -> str:
    if not isinstance(value, str):
        raise EnvelopeValidationError("message_id must be a string")
    try:
        parsed = uuid.UUID(value)
    except ValueError as exc:
        raise EnvelopeValidationError("message_id must be a canonical UUIDv4") from exc
    if str(parsed) != value or parsed.version != 4:
        raise EnvelopeValidationError("message_id must be a canonical lowercase UUIDv4")
    return value


def _validate_key_id(value: object, field: str) -> str:
    if not isinstance(value, str) or _KEY_ID_RE.fullmatch(value) is None:
        raise EnvelopeValidationError(f"{field} must be 64 lowercase hex characters")
    return value


def _validate_binary_field(
    value: object,
    field: str,
    *,
    exact_size: int | None = None,
) -> bytes:
    if not isinstance(value, str):
        raise EnvelopeValidationError(f"{field} must be a base64url string")
    decoded = decode_b64url(value, field=field)
    if exact_size is not None and len(decoded) != exact_size:
        raise EnvelopeValidationError(f"{field} must decode to {exact_size} bytes")
    return decoded


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise EnvelopeValidationError(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> object:
    raise EnvelopeValidationError(f"invalid JSON constant: {value}")


@dataclass(frozen=True, slots=True)
class MessageEnvelope:
    """The exact 13-field message envelope carried by the server."""

    version: int
    sender_id: str
    recipient_id: str
    message_id: str
    counter: int
    timestamp: int
    nonce: str
    wrapped_key: str
    ciphertext: str
    tag: str
    signature: str
    sender_key_id: str
    recipient_key_id: str

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        """Validate every field and fail closed on any protocol violation."""
        _require_int(self.version, "version", minimum=PROTOCOL_VERSION, maximum=PROTOCOL_VERSION)
        _validate_user_id(self.sender_id, "sender_id")
        _validate_user_id(self.recipient_id, "recipient_id")
        _validate_message_id(self.message_id)
        _require_int(self.counter, "counter", minimum=0, maximum=MAX_COUNTER)
        _require_int(self.timestamp, "timestamp", minimum=1, maximum=MAX_TIMESTAMP)
        _validate_binary_field(self.nonce, "nonce", exact_size=NONCE_SIZE)
        _validate_binary_field(self.wrapped_key, "wrapped_key", exact_size=WRAPPED_KEY_SIZE)
        _validate_binary_field(self.ciphertext, "ciphertext")
        _validate_binary_field(self.tag, "tag", exact_size=TAG_SIZE)
        _validate_binary_field(self.signature, "signature", exact_size=SIGNATURE_SIZE)
        _validate_key_id(self.sender_key_id, "sender_key_id")
        _validate_key_id(self.recipient_key_id, "recipient_key_id")

    def to_dict(self) -> dict[str, object]:
        """Return the wire object with all 13 fields."""
        return {field: getattr(self, field) for field in ENVELOPE_FIELDS}

    def to_json(self) -> str:
        """Return the canonical JSON for this complete envelope."""
        return canonical_json(self.to_dict())

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> MessageEnvelope:
        """Validate an exact-shape envelope mapping, rejecting extra fields."""
        if not isinstance(data, Mapping):
            raise EnvelopeValidationError("envelope must be a JSON object")
        keys = set(data.keys())
        expected = set(ENVELOPE_FIELDS)
        missing = expected - keys
        extra = keys - expected
        if missing or extra:
            parts: list[str] = []
            if missing:
                parts.append("missing fields: " + ", ".join(sorted(missing)))
            if extra:
                parts.append("unexpected fields: " + ", ".join(sorted(map(str, extra))))
            raise EnvelopeValidationError("; ".join(parts))
        values = {field: data[field] for field in ENVELOPE_FIELDS}
        return cls(**values)  # type: ignore[arg-type]

    @classmethod
    def from_json(cls, raw: str | bytes) -> MessageEnvelope:
        """Parse strict JSON into an envelope, rejecting duplicates and constants."""
        if isinstance(raw, bytes):
            try:
                raw = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise EnvelopeValidationError("envelope is not valid UTF-8") from exc
        if not isinstance(raw, str):
            raise EnvelopeValidationError("envelope JSON must be str or bytes")
        try:
            parsed = json.loads(
                raw,
                object_pairs_hook=_reject_duplicate_keys,
                parse_constant=_reject_json_constant,
            )
        except json.JSONDecodeError as exc:
            raise EnvelopeValidationError("envelope is not valid JSON") from exc
        if not isinstance(parsed, Mapping):
            raise EnvelopeValidationError("envelope must be a JSON object")
        return cls.from_dict(parsed)


def _as_envelope(envelope: MessageEnvelope | Mapping[str, object]) -> MessageEnvelope:
    if isinstance(envelope, MessageEnvelope):
        return envelope
    if isinstance(envelope, Mapping):
        return MessageEnvelope.from_dict(envelope)
    raise EnvelopeValidationError("expected MessageEnvelope or mapping")


def signing_bytes(envelope: MessageEnvelope | Mapping[str, object]) -> bytes:
    """Return canonical bytes signed by Ed25519 (all fields except signature)."""
    env = _as_envelope(envelope)
    data = env.to_dict()
    del data["signature"]
    return canonical_json_bytes(data)


def canonical_aad(
    *,
    sender_id: str,
    recipient_id: str,
    message_id: str,
    counter: int,
    timestamp: int,
) -> bytes:
    """Return canonical AAD bytes binding the five authenticated header fields."""
    payload: dict[str, object] = {
        "sender_id": _validate_user_id(sender_id, "sender_id"),
        "recipient_id": _validate_user_id(recipient_id, "recipient_id"),
        "message_id": _validate_message_id(message_id),
        "counter": _require_int(counter, "counter", minimum=0, maximum=MAX_COUNTER),
        "timestamp": _require_int(timestamp, "timestamp", minimum=1, maximum=MAX_TIMESTAMP),
    }
    return canonical_json_bytes(payload)


def aad_bytes(envelope: MessageEnvelope | Mapping[str, object]) -> bytes:
    """Return canonical AAD bytes for an envelope's bound header fields."""
    env = _as_envelope(envelope)
    return canonical_aad(
        sender_id=env.sender_id,
        recipient_id=env.recipient_id,
        message_id=env.message_id,
        counter=env.counter,
        timestamp=env.timestamp,
    )

"""Encrypted client keystore data model (Issue #7).

The model stores identity metadata, KDF parameters, public-key references and
encrypted private-key records only. It never contains plaintext private keys
or passphrases. Key generation and encryption are implemented in Issue #8
using vetted libraries (``cryptography`` and ``argon2-cffi``).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

KEYSTORE_SCHEMA_VERSION = 1
ARGON2_ALGORITHM = "argon2id"
AES_GCM_CIPHER = "aes-256-gcm"
RSA_ALGORITHM = "rsa-3072"
ED25519_ALGORITHM = "ed25519"

SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
DERIVED_KEY_SIZE = 32

DEFAULT_ARGON2_TIME_COST = 3
DEFAULT_ARGON2_MEMORY_COST_KIB = 65536
DEFAULT_ARGON2_PARALLELISM = 4

MIN_TIME_COST = 1
MAX_TIME_COST = 10
MIN_MEMORY_COST_KIB = 8192
MAX_MEMORY_COST_KIB = 262144
MIN_PARALLELISM = 1
MAX_PARALLELISM = 16

DEFAULT_KEYSTORE_DIRNAME = ".securechat"
DEFAULT_KEYSTORE_FILENAME = "keystore.json"

_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_KEY_ID_RE = re.compile(r"^[0-9a-f]{64}$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]*$")


class KeystoreValidationError(ValueError):
    """Raised when the keystore structure or one of its fields is invalid."""


def default_keystore_path(home: Path | None = None) -> Path:
    """Return the default per-user keystore path."""
    base = Path.home() if home is None else Path(home)
    return base / DEFAULT_KEYSTORE_DIRNAME / DEFAULT_KEYSTORE_FILENAME


def _encode_b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _decode_b64url(value: object, field: str) -> bytes:
    if not isinstance(value, str) or _B64URL_RE.fullmatch(value) is None:
        raise KeystoreValidationError(f"{field} must be unpadded base64url")
    padding = "=" * (-len(value) % 4)
    try:
        decoded = base64.urlsafe_b64decode(value + padding)
    except (binascii.Error, ValueError) as exc:
        raise KeystoreValidationError(f"{field} is not valid base64url") from exc
    if _encode_b64url(decoded) != value:
        raise KeystoreValidationError(f"{field} is not canonical base64url")
    return decoded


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
        raise KeystoreValidationError("value is not canonical-JSON serializable") from exc


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise KeystoreValidationError(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> object:
    raise KeystoreValidationError(f"invalid JSON constant: {value}")


def _require_exact_keys(
    data: Mapping[str, object],
    expected: tuple[str, ...],
    label: str,
) -> None:
    if not isinstance(data, Mapping):
        raise KeystoreValidationError(f"{label} must be a JSON object")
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
        raise KeystoreValidationError(f"{label}: " + "; ".join(parts))


def _require_int(
    value: object,
    field: str,
    *,
    minimum: int,
    maximum: int,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise KeystoreValidationError(f"{field} must be an integer")
    if not minimum <= value <= maximum:
        raise KeystoreValidationError(f"{field} must be between {minimum} and {maximum}")
    return value


def _validate_username(value: object, field: str = "username") -> str:
    if not isinstance(value, str) or _USERNAME_RE.fullmatch(value) is None:
        raise KeystoreValidationError(f"{field} must match [A-Za-z0-9_.-]{{1,64}}")
    return value


def _validate_binary_field(
    value: object,
    field: str,
    *,
    exact_size: int | None = None,
    minimum_size: int = 0,
) -> bytes:
    decoded = _decode_b64url(value, field)
    if exact_size is not None and len(decoded) != exact_size:
        raise KeystoreValidationError(f"{field} must decode to {exact_size} bytes")
    if len(decoded) < minimum_size:
        raise KeystoreValidationError(f"{field} must decode to at least {minimum_size} bytes")
    return decoded


@dataclass(frozen=True, slots=True)
class IdentityMetadata:
    """Non-secret local account identity metadata."""

    username: str
    created_at: int

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        _validate_username(self.username, "identity.username")
        _require_int(
            self.created_at,
            "identity.created_at",
            minimum=1,
            maximum=2**53 - 1,
        )

    def to_dict(self) -> dict[str, object]:
        return {"username": self.username, "created_at": self.created_at}

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> IdentityMetadata:
        _require_exact_keys(data, ("username", "created_at"), "identity")
        return cls(username=data["username"], created_at=data["created_at"])  # type: ignore[arg-type]


@dataclass(frozen=True, slots=True)
class KdfParameters:
    """Argon2id parameters for deriving the keystore encryption key."""

    salt: str
    algorithm: str = ARGON2_ALGORITHM
    time_cost: int = DEFAULT_ARGON2_TIME_COST
    memory_cost_kib: int = DEFAULT_ARGON2_MEMORY_COST_KIB
    parallelism: int = DEFAULT_ARGON2_PARALLELISM
    hash_len: int = DERIVED_KEY_SIZE

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        if self.algorithm != ARGON2_ALGORITHM:
            raise KeystoreValidationError(f"kdf.algorithm must be {ARGON2_ALGORITHM!r}")
        _validate_binary_field(self.salt, "kdf.salt", exact_size=SALT_SIZE)
        _require_int(
            self.time_cost,
            "kdf.time_cost",
            minimum=MIN_TIME_COST,
            maximum=MAX_TIME_COST,
        )
        _require_int(
            self.memory_cost_kib,
            "kdf.memory_cost_kib",
            minimum=MIN_MEMORY_COST_KIB,
            maximum=MAX_MEMORY_COST_KIB,
        )
        _require_int(
            self.parallelism,
            "kdf.parallelism",
            minimum=MIN_PARALLELISM,
            maximum=MAX_PARALLELISM,
        )
        _require_int(
            self.hash_len,
            "kdf.hash_len",
            minimum=DERIVED_KEY_SIZE,
            maximum=DERIVED_KEY_SIZE,
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "algorithm": self.algorithm,
            "salt": self.salt,
            "time_cost": self.time_cost,
            "memory_cost_kib": self.memory_cost_kib,
            "parallelism": self.parallelism,
            "hash_len": self.hash_len,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> KdfParameters:
        expected = (
            "algorithm",
            "salt",
            "time_cost",
            "memory_cost_kib",
            "parallelism",
            "hash_len",
        )
        _require_exact_keys(data, expected, "kdf")
        return cls(
            salt=data["salt"],  # type: ignore[arg-type]
            algorithm=data["algorithm"],  # type: ignore[arg-type]
            time_cost=data["time_cost"],  # type: ignore[arg-type]
            memory_cost_kib=data["memory_cost_kib"],  # type: ignore[arg-type]
            parallelism=data["parallelism"],  # type: ignore[arg-type]
            hash_len=data["hash_len"],  # type: ignore[arg-type]
        )


@dataclass(frozen=True, slots=True)
class EncryptedPrivateKey:
    """Encrypted private-key record: no plaintext key material is stored."""

    cipher: str
    nonce: str
    ciphertext: str
    tag: str

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        if self.cipher != AES_GCM_CIPHER:
            raise KeystoreValidationError(f"private_key.cipher must be {AES_GCM_CIPHER!r}")
        _validate_binary_field(self.nonce, "private_key.nonce", exact_size=NONCE_SIZE)
        _validate_binary_field(self.ciphertext, "private_key.ciphertext", minimum_size=1)
        _validate_binary_field(self.tag, "private_key.tag", exact_size=TAG_SIZE)

    def to_dict(self) -> dict[str, object]:
        return {
            "cipher": self.cipher,
            "nonce": self.nonce,
            "ciphertext": self.ciphertext,
            "tag": self.tag,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> EncryptedPrivateKey:
        _require_exact_keys(data, ("cipher", "nonce", "ciphertext", "tag"), "private_key")
        return cls(
            cipher=data["cipher"],  # type: ignore[arg-type]
            nonce=data["nonce"],  # type: ignore[arg-type]
            ciphertext=data["ciphertext"],  # type: ignore[arg-type]
            tag=data["tag"],  # type: ignore[arg-type]
        )


@dataclass(frozen=True, slots=True)
class KeyEntry:
    """Public-key reference plus the encrypted private-key record."""

    algorithm: str
    key_id: str
    public_key: str
    private_key: EncryptedPrivateKey

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        if self.algorithm not in (RSA_ALGORITHM, ED25519_ALGORITHM):
            raise KeystoreValidationError(
                f"key.algorithm must be {RSA_ALGORITHM!r} or {ED25519_ALGORITHM!r}"
            )
        if not isinstance(self.key_id, str) or _KEY_ID_RE.fullmatch(self.key_id) is None:
            raise KeystoreValidationError("key.key_id must be 64 lowercase hex characters")
        public_der = _validate_binary_field(self.public_key, "key.public_key", minimum_size=1)
        expected_key_id = hashlib.sha256(public_der).hexdigest()
        if self.key_id != expected_key_id:
            raise KeystoreValidationError("key.key_id does not match SHA-256 of the DER public key")
        if not isinstance(self.private_key, EncryptedPrivateKey):
            raise KeystoreValidationError("key.private_key must be an EncryptedPrivateKey")

    def to_dict(self) -> dict[str, object]:
        return {
            "algorithm": self.algorithm,
            "key_id": self.key_id,
            "public_key": self.public_key,
            "private_key": self.private_key.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> KeyEntry:
        _require_exact_keys(data, ("algorithm", "key_id", "public_key", "private_key"), "key")
        private_key = data["private_key"]
        if not isinstance(private_key, Mapping):
            raise KeystoreValidationError("key.private_key must be a JSON object")
        return cls(
            algorithm=data["algorithm"],  # type: ignore[arg-type]
            key_id=data["key_id"],  # type: ignore[arg-type]
            public_key=data["public_key"],  # type: ignore[arg-type]
            private_key=EncryptedPrivateKey.from_dict(private_key),
        )


@dataclass(frozen=True, slots=True)
class Keystore:
    """Versioned local keystore containing encrypted private keys only."""

    schema_version: int
    identity: IdentityMetadata
    kdf: KdfParameters
    rsa: KeyEntry
    ed25519: KeyEntry

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        _require_int(
            self.schema_version,
            "schema_version",
            minimum=KEYSTORE_SCHEMA_VERSION,
            maximum=KEYSTORE_SCHEMA_VERSION,
        )
        if not isinstance(self.identity, IdentityMetadata):
            raise KeystoreValidationError("identity must be an IdentityMetadata")
        if not isinstance(self.kdf, KdfParameters):
            raise KeystoreValidationError("kdf must be KdfParameters")
        if not isinstance(self.rsa, KeyEntry):
            raise KeystoreValidationError("rsa key must be a KeyEntry")
        if not isinstance(self.ed25519, KeyEntry):
            raise KeystoreValidationError("ed25519 key must be a KeyEntry")
        if self.rsa.algorithm != RSA_ALGORITHM:
            raise KeystoreValidationError(f"rsa.algorithm must be {RSA_ALGORITHM!r}")
        if self.ed25519.algorithm != ED25519_ALGORITHM:
            raise KeystoreValidationError(f"ed25519.algorithm must be {ED25519_ALGORITHM!r}")

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": self.schema_version,
            "identity": self.identity.to_dict(),
            "kdf": self.kdf.to_dict(),
            "keys": {
                "rsa": self.rsa.to_dict(),
                "ed25519": self.ed25519.to_dict(),
            },
        }

    def to_json(self) -> str:
        return _canonical_json(self.to_dict())

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> Keystore:
        _require_exact_keys(
            data,
            ("schema_version", "identity", "kdf", "keys"),
            "keystore",
        )
        identity = data["identity"]
        kdf = data["kdf"]
        keys = data["keys"]
        if not isinstance(identity, Mapping):
            raise KeystoreValidationError("identity must be a JSON object")
        if not isinstance(kdf, Mapping):
            raise KeystoreValidationError("kdf must be a JSON object")
        if not isinstance(keys, Mapping):
            raise KeystoreValidationError("keys must be a JSON object")
        _require_exact_keys(keys, ("rsa", "ed25519"), "keys")
        rsa = keys["rsa"]
        ed25519 = keys["ed25519"]
        if not isinstance(rsa, Mapping):
            raise KeystoreValidationError("keys.rsa must be a JSON object")
        if not isinstance(ed25519, Mapping):
            raise KeystoreValidationError("keys.ed25519 must be a JSON object")
        return cls(
            schema_version=data["schema_version"],  # type: ignore[arg-type]
            identity=IdentityMetadata.from_dict(identity),
            kdf=KdfParameters.from_dict(kdf),
            rsa=KeyEntry.from_dict(rsa),
            ed25519=KeyEntry.from_dict(ed25519),
        )

    @classmethod
    def from_json(cls, raw: str | bytes) -> Keystore:
        if isinstance(raw, bytes):
            try:
                raw = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise KeystoreValidationError("keystore is not valid UTF-8") from exc
        if not isinstance(raw, str):
            raise KeystoreValidationError("keystore JSON must be str or bytes")
        try:
            parsed = json.loads(
                raw,
                object_pairs_hook=_reject_duplicate_keys,
                parse_constant=_reject_json_constant,
            )
        except json.JSONDecodeError as exc:
            raise KeystoreValidationError("keystore is not valid JSON") from exc
        if not isinstance(parsed, Mapping):
            raise KeystoreValidationError("keystore must be a JSON object")
        return cls.from_dict(parsed)


__all__ = [
    "AES_GCM_CIPHER",
    "ARGON2_ALGORITHM",
    "DEFAULT_ARGON2_MEMORY_COST_KIB",
    "DEFAULT_ARGON2_PARALLELISM",
    "DEFAULT_ARGON2_TIME_COST",
    "DEFAULT_KEYSTORE_DIRNAME",
    "DEFAULT_KEYSTORE_FILENAME",
    "DERIVED_KEY_SIZE",
    "ED25519_ALGORITHM",
    "EncryptedPrivateKey",
    "IdentityMetadata",
    "KEYSTORE_SCHEMA_VERSION",
    "KdfParameters",
    "KeyEntry",
    "Keystore",
    "KeystoreValidationError",
    "NONCE_SIZE",
    "RSA_ALGORITHM",
    "SALT_SIZE",
    "TAG_SIZE",
    "default_keystore_path",
]

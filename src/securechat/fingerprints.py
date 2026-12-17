"""Peer public-key bundle and deterministic SHA-256 fingerprints (Issue #14).

The fingerprint is SHA-256 over canonical UTF-8 JSON containing:
  - a fixed domain-separation string and schema version;
  - the peer identity (username);
  - both public keys encoded as canonical unpadded base64url DER SPKI; and
  - both key IDs derived as SHA-256 hex of the DER SPKI.
Object keys and fields are labelled explicitly, so values cannot be
ambiguously concatenated or reordered. Both keys must be present and valid
(RSA-3072 for encryption and Ed25519 for signing).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from securechat.keystore import (
    ED25519_ALGORITHM,
    RSA_ALGORITHM,
    RSA_KEY_SIZE,
    Keystore,
)

FINGERPRINT_SCHEMA_VERSION = 1
FINGERPRINT_DOMAIN = "securechat.peer-key-fingerprint.v1"
FINGERPRINT_HEX_LENGTH = 64

_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_KEY_ID_RE = re.compile(r"^[0-9a-f]{64}$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]*$")


class FingerprintError(ValueError):
    """Raised when peer identity/public-key material is invalid or malformed."""


def _encode_b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _decode_b64url(value: object, field: str) -> bytes:
    if not isinstance(value, str) or _B64URL_RE.fullmatch(value) is None:
        raise FingerprintError(f"{field} must be unpadded base64url")
    padding = "=" * (-len(value) % 4)
    try:
        decoded = base64.urlsafe_b64decode(value + padding)
    except (binascii.Error, ValueError) as exc:
        raise FingerprintError(f"{field} is not valid base64url") from exc
    if _encode_b64url(decoded) != value:
        raise FingerprintError(f"{field} is not canonical base64url")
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
        raise FingerprintError("fingerprint payload is not canonical JSON") from exc


def _validate_identity(value: object, field: str = "username") -> str:
    if not isinstance(value, str) or _USERNAME_RE.fullmatch(value) is None:
        raise FingerprintError(f"{field} must match [A-Za-z0-9_.-]{{1,64}}")
    return value


def _validate_key_id(value: object, field: str) -> str:
    if not isinstance(value, str) or _KEY_ID_RE.fullmatch(value) is None:
        raise FingerprintError(f"{field} must be 64 lowercase hex characters")
    return value


def _validate_public_key_der(der: bytes, *, kind: str, field: str) -> None:
    try:
        key = serialization.load_der_public_key(der)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise FingerprintError(f"{field} is not a valid DER SPKI public key") from exc
    if kind == "rsa":
        if not isinstance(key, rsa.RSAPublicKey) or key.key_size != RSA_KEY_SIZE:
            raise FingerprintError(f"{field} must be an RSA-{RSA_KEY_SIZE} public key")
    elif kind == "ed25519":
        if not isinstance(key, ed25519.Ed25519PublicKey):
            raise FingerprintError(f"{field} must be an Ed25519 public key")
    else:
        raise FingerprintError(f"unsupported public key kind: {kind!r}")
    canonical_der = key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    if canonical_der != der:
        raise FingerprintError(f"{field} must use canonical DER SPKI encoding")


@dataclass(frozen=True, slots=True)
class PeerPublicKeys:
    """Validated public identity material for one peer (server data untrusted)."""

    username: str
    rsa_key_id: str
    rsa_public_key: str
    ed25519_key_id: str
    ed25519_public_key: str

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        _validate_identity(self.username)
        rsa_der = _decode_b64url(self.rsa_public_key, "rsa_public_key")
        ed_der = _decode_b64url(self.ed25519_public_key, "ed25519_public_key")
        _validate_key_id(self.rsa_key_id, "rsa_key_id")
        _validate_key_id(self.ed25519_key_id, "ed25519_key_id")
        if hashlib.sha256(rsa_der).hexdigest() != self.rsa_key_id:
            raise FingerprintError("rsa_key_id does not match SHA-256 of rsa_public_key")
        if hashlib.sha256(ed_der).hexdigest() != self.ed25519_key_id:
            raise FingerprintError("ed25519_key_id does not match SHA-256 of ed25519_public_key")
        _validate_public_key_der(rsa_der, kind="rsa", field="rsa_public_key")
        _validate_public_key_der(ed_der, kind="ed25519", field="ed25519_public_key")

    @classmethod
    def from_public_keys(
        cls,
        username: str,
        *,
        rsa_public_key: rsa.RSAPublicKey,
        ed25519_public_key: ed25519.Ed25519PublicKey,
    ) -> PeerPublicKeys:
        _validate_identity(username)
        if not isinstance(rsa_public_key, rsa.RSAPublicKey):
            raise FingerprintError("rsa_public_key must be an RSA public key")
        if rsa_public_key.key_size != RSA_KEY_SIZE:
            raise FingerprintError(f"rsa_public_key must be RSA-{RSA_KEY_SIZE}")
        if not isinstance(ed25519_public_key, ed25519.Ed25519PublicKey):
            raise FingerprintError("ed25519_public_key must be an Ed25519 public key")
        rsa_der = rsa_public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        ed_der = ed25519_public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        return cls(
            username=username,
            rsa_key_id=hashlib.sha256(rsa_der).hexdigest(),
            rsa_public_key=_encode_b64url(rsa_der),
            ed25519_key_id=hashlib.sha256(ed_der).hexdigest(),
            ed25519_public_key=_encode_b64url(ed_der),
        )

    @classmethod
    def from_keystore(cls, keystore: Keystore) -> PeerPublicKeys:
        if not isinstance(keystore, Keystore):
            raise FingerprintError("keystore must be a Keystore")
        if keystore.rsa.algorithm != RSA_ALGORITHM:
            raise FingerprintError(f"keystore rsa key must be {RSA_ALGORITHM!r}")
        if keystore.ed25519.algorithm != ED25519_ALGORITHM:
            raise FingerprintError(f"keystore ed25519 key must be {ED25519_ALGORITHM!r}")
        return cls(
            username=keystore.identity.username,
            rsa_key_id=keystore.rsa.key_id,
            rsa_public_key=keystore.rsa.public_key,
            ed25519_key_id=keystore.ed25519.key_id,
            ed25519_public_key=keystore.ed25519.public_key,
        )

    def to_dict(self) -> dict[str, str]:
        return {
            "username": self.username,
            "rsa_key_id": self.rsa_key_id,
            "rsa_public_key": self.rsa_public_key,
            "ed25519_key_id": self.ed25519_key_id,
            "ed25519_public_key": self.ed25519_public_key,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> PeerPublicKeys:
        if not isinstance(data, Mapping):
            raise FingerprintError("peer key data must be a JSON object")
        expected = (
            "username",
            "rsa_key_id",
            "rsa_public_key",
            "ed25519_key_id",
            "ed25519_public_key",
        )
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
            raise FingerprintError("peer key data: " + "; ".join(parts))
        return cls(**{field: data[field] for field in expected})  # type: ignore[arg-type]

    def fingerprint(self) -> str:
        return compute_fingerprint(self)


def compute_fingerprint(keys: PeerPublicKeys) -> str:
    """Return the deterministic lowercase hex SHA-256 fingerprint for both keys."""
    if not isinstance(keys, PeerPublicKeys):
        raise FingerprintError("keys must be a PeerPublicKeys instance")
    payload = {
        "domain": FINGERPRINT_DOMAIN,
        "schema_version": FINGERPRINT_SCHEMA_VERSION,
        "identity": keys.username,
        "keys": {
            ED25519_ALGORITHM: {
                "algorithm": ED25519_ALGORITHM,
                "key_id": keys.ed25519_key_id,
                "public_key": keys.ed25519_public_key,
            },
            RSA_ALGORITHM: {
                "algorithm": RSA_ALGORITHM,
                "key_id": keys.rsa_key_id,
                "public_key": keys.rsa_public_key,
            },
        },
    }
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


__all__ = [
    "ED25519_ALGORITHM",
    "FINGERPRINT_DOMAIN",
    "FINGERPRINT_HEX_LENGTH",
    "FINGERPRINT_SCHEMA_VERSION",
    "FingerprintError",
    "PeerPublicKeys",
    "RSA_ALGORITHM",
    "compute_fingerprint",
]

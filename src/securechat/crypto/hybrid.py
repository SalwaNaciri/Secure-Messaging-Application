"""Hybrid AES-256-GCM + RSA-OAEP encryption (Issue #9).

Each message uses a fresh random 256-bit AES key and a fresh random 96-bit
nonce. The AES key is wrapped for the recipient with RSA-OAEP (SHA-256 with
MGF1-SHA256) on an RSA-3072 key. The canonical envelope AAD from Issue #6 is
bound into AES-GCM so a ciphertext cannot be replayed or redirected with
different context fields.
"""

from __future__ import annotations

import secrets
from collections.abc import Mapping
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from securechat.protocol.envelope import (
    NONCE_SIZE,
    TAG_SIZE,
    WRAPPED_KEY_SIZE,
    EnvelopeValidationError,
    MessageEnvelope,
    canonical_aad,
    decode_b64url,
    encode_b64url,
)

AES_KEY_SIZE = 32
GCM_TAG_SIZE = TAG_SIZE
RSA_KEY_SIZE = 3072


class HybridEncryptionError(ValueError):
    """Raised when encryption input or ciphertext metadata is invalid."""


class HybridDecryptionError(HybridEncryptionError):
    """Raised when unwrapping, authentication, or context verification fails."""


@dataclass(frozen=True, slots=True)
class HybridCiphertext:
    """Ciphertext fields ready to be placed into a message envelope."""

    nonce: str
    wrapped_key: str
    ciphertext: str
    tag: str

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        try:
            nonce = decode_b64url(self.nonce, field="nonce")
            wrapped_key = decode_b64url(self.wrapped_key, field="wrapped_key")
            decode_b64url(self.ciphertext, field="ciphertext")
            tag = decode_b64url(self.tag, field="tag")
        except EnvelopeValidationError as exc:
            raise HybridEncryptionError(f"invalid hybrid ciphertext: {exc}") from exc
        if len(nonce) != NONCE_SIZE:
            raise HybridEncryptionError(f"nonce must decode to {NONCE_SIZE} bytes")
        if len(wrapped_key) != WRAPPED_KEY_SIZE:
            raise HybridEncryptionError(f"wrapped_key must decode to {WRAPPED_KEY_SIZE} bytes")
        if len(tag) != GCM_TAG_SIZE:
            raise HybridEncryptionError(f"tag must decode to {GCM_TAG_SIZE} bytes")

    def to_dict(self) -> dict[str, str]:
        return {
            "nonce": self.nonce,
            "wrapped_key": self.wrapped_key,
            "ciphertext": self.ciphertext,
            "tag": self.tag,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> HybridCiphertext:
        expected = ("nonce", "wrapped_key", "ciphertext", "tag")
        if not isinstance(data, Mapping):
            raise HybridEncryptionError("ciphertext must be a JSON object")
        keys = set(data.keys())
        expected_set = set(expected)
        if keys != expected_set:
            missing = expected_set - keys
            extra = keys - expected_set
            details: list[str] = []
            if missing:
                details.append("missing fields: " + ", ".join(sorted(missing)))
            if extra:
                details.append("unexpected fields: " + ", ".join(sorted(map(str, extra))))
            raise HybridEncryptionError("ciphertext: " + "; ".join(details))
        return cls(
            nonce=data["nonce"],  # type: ignore[arg-type]
            wrapped_key=data["wrapped_key"],  # type: ignore[arg-type]
            ciphertext=data["ciphertext"],  # type: ignore[arg-type]
            tag=data["tag"],  # type: ignore[arg-type]
        )

    @classmethod
    def from_envelope(cls, envelope: MessageEnvelope) -> HybridCiphertext:
        if not isinstance(envelope, MessageEnvelope):
            raise HybridEncryptionError("envelope must be a MessageEnvelope")
        return cls(
            nonce=envelope.nonce,
            wrapped_key=envelope.wrapped_key,
            ciphertext=envelope.ciphertext,
            tag=envelope.tag,
        )


def _oaep_padding() -> padding.OAEP:
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def _plaintext_bytes(plaintext: str | bytes) -> bytes:
    if isinstance(plaintext, str):
        return plaintext.encode("utf-8")
    if isinstance(plaintext, bytes):
        return plaintext
    raise HybridEncryptionError("plaintext must be str or bytes")


def _validate_public_key(public_key: object) -> rsa.RSAPublicKey:
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise HybridEncryptionError("recipient_public_key must be an RSA public key")
    if public_key.key_size != RSA_KEY_SIZE:
        raise HybridEncryptionError(f"recipient_public_key must be RSA-{RSA_KEY_SIZE}")
    return public_key


def _validate_private_key(private_key: object) -> rsa.RSAPrivateKey:
    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise HybridDecryptionError("recipient_private_key must be an RSA private key")
    if private_key.key_size != RSA_KEY_SIZE:
        raise HybridDecryptionError(f"recipient_private_key must be RSA-{RSA_KEY_SIZE}")
    return private_key


def encrypt_message(
    plaintext: str | bytes,
    *,
    sender_id: str,
    recipient_id: str,
    message_id: str,
    counter: int,
    timestamp: int,
    recipient_public_key: rsa.RSAPublicKey,
) -> HybridCiphertext:
    """Encrypt plaintext with a fresh AES-256-GCM key wrapped for the recipient."""
    public_key = _validate_public_key(recipient_public_key)
    plaintext_bytes = _plaintext_bytes(plaintext)
    try:
        aad = canonical_aad(
            sender_id=sender_id,
            recipient_id=recipient_id,
            message_id=message_id,
            counter=counter,
            timestamp=timestamp,
        )
    except EnvelopeValidationError as exc:
        raise HybridEncryptionError(f"invalid AAD fields: {exc}") from exc

    aes_key = secrets.token_bytes(AES_KEY_SIZE)
    nonce = secrets.token_bytes(NONCE_SIZE)
    wrapped_key = public_key.encrypt(aes_key, _oaep_padding())
    try:
        sealed = AESGCM(aes_key).encrypt(nonce, plaintext_bytes, aad)
    except (TypeError, ValueError) as exc:
        raise HybridEncryptionError("encryption failed") from exc
    ciphertext = sealed[:-GCM_TAG_SIZE]
    tag = sealed[-GCM_TAG_SIZE:]
    return HybridCiphertext(
        nonce=encode_b64url(nonce),
        wrapped_key=encode_b64url(wrapped_key),
        ciphertext=encode_b64url(ciphertext),
        tag=encode_b64url(tag),
    )


def decrypt_message(
    ciphertext: HybridCiphertext | MessageEnvelope,
    *,
    sender_id: str,
    recipient_id: str,
    message_id: str,
    counter: int,
    timestamp: int,
    recipient_private_key: rsa.RSAPrivateKey,
) -> bytes:
    """Unwrap and decrypt a message; return plaintext only if authentic."""
    if isinstance(ciphertext, MessageEnvelope):
        hybrid = HybridCiphertext.from_envelope(ciphertext)
    elif isinstance(ciphertext, HybridCiphertext):
        hybrid = ciphertext
    else:
        raise HybridDecryptionError("ciphertext must be HybridCiphertext or MessageEnvelope")
    private_key = _validate_private_key(recipient_private_key)
    try:
        aad = canonical_aad(
            sender_id=sender_id,
            recipient_id=recipient_id,
            message_id=message_id,
            counter=counter,
            timestamp=timestamp,
        )
    except EnvelopeValidationError as exc:
        raise HybridDecryptionError(f"invalid AAD fields: {exc}") from exc

    nonce = decode_b64url(hybrid.nonce, field="nonce")
    wrapped_key = decode_b64url(hybrid.wrapped_key, field="wrapped_key")
    body = decode_b64url(hybrid.ciphertext, field="ciphertext")
    tag = decode_b64url(hybrid.tag, field="tag")
    try:
        aes_key = private_key.decrypt(wrapped_key, _oaep_padding())
    except (TypeError, ValueError) as exc:
        raise HybridDecryptionError("message decryption failed: key unwrap failed") from exc
    if len(aes_key) != AES_KEY_SIZE:
        raise HybridDecryptionError("message decryption failed: invalid wrapped key")
    try:
        return AESGCM(aes_key).decrypt(nonce, body + tag, aad)
    except (InvalidTag, ValueError) as exc:
        raise HybridDecryptionError("message decryption failed: authentication failed") from exc


__all__ = [
    "AES_KEY_SIZE",
    "GCM_TAG_SIZE",
    "HybridCiphertext",
    "HybridDecryptionError",
    "HybridEncryptionError",
    "NONCE_SIZE",
    "RSA_KEY_SIZE",
    "WRAPPED_KEY_SIZE",
    "decrypt_message",
    "encrypt_message",
]

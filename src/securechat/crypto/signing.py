"""Deterministic Ed25519 signing and verification for message envelopes (Issue #10)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

from securechat.protocol.envelope import (
    SIGNATURE_SIZE,
    EnvelopeValidationError,
    MessageEnvelope,
    decode_b64url,
    encode_b64url,
    signing_bytes,
)


class EnvelopeSignatureError(ValueError):
    """Raised when signing input is not a valid envelope or Ed25519 key."""


def sign_envelope(
    envelope: MessageEnvelope,
    sender_private_key: ed25519.Ed25519PrivateKey,
) -> MessageEnvelope:
    """Return a copy of envelope with a deterministic base64url Ed25519 signature."""
    if not isinstance(envelope, MessageEnvelope):
        raise EnvelopeSignatureError("envelope must be a MessageEnvelope")
    if not isinstance(sender_private_key, ed25519.Ed25519PrivateKey):
        raise EnvelopeSignatureError("sender_private_key must be an Ed25519 private key")
    signature = sender_private_key.sign(signing_bytes(envelope))
    return replace(envelope, signature=encode_b64url(signature))


def verify_envelope(
    envelope: MessageEnvelope | Mapping[str, object],
    sender_public_key: ed25519.Ed25519PublicKey,
) -> bool:
    """Return True only for a well-formed envelope with a valid Ed25519 signature."""
    if not isinstance(sender_public_key, ed25519.Ed25519PublicKey):
        return False
    try:
        env = (
            envelope
            if isinstance(envelope, MessageEnvelope)
            else MessageEnvelope.from_dict(envelope)
        )
        signature = decode_b64url(env.signature, field="signature")
        if len(signature) != SIGNATURE_SIZE:
            return False
        sender_public_key.verify(signature, signing_bytes(env))
    except (EnvelopeValidationError, InvalidSignature, TypeError, ValueError):
        return False
    return True


__all__ = [
    "EnvelopeSignatureError",
    "sign_envelope",
    "verify_envelope",
]

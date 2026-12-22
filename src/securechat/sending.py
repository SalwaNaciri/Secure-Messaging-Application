"""Build encrypted and signed outbound message envelopes."""

from __future__ import annotations

import time
import uuid

from securechat.crypto.hybrid import HybridEncryptionError, encrypt_message
from securechat.crypto.signing import EnvelopeSignatureError, sign_envelope
from securechat.fingerprints import PeerPublicKeys
from securechat.key_exchange import KeyExchangeError, load_peer_key_objects
from securechat.keystore import Keystore, UnlockedKeyMaterial
from securechat.protocol.envelope import (
    PROTOCOL_VERSION,
    SIGNATURE_SIZE,
    EnvelopeValidationError,
    MessageEnvelope,
    encode_b64url,
)


class OutboundMessageError(ValueError):
    """Raised when an outbound envelope cannot be encrypted and signed."""


def build_signed_envelope(
    *,
    keystore: Keystore,
    unlocked: UnlockedKeyMaterial,
    peer_keys: PeerPublicKeys,
    plaintext: str,
    counter: int,
    message_id: str | None = None,
    timestamp: int | None = None,
) -> MessageEnvelope:
    """Encrypt plaintext for a peer, sign the envelope, and return it."""
    if not isinstance(keystore, Keystore):
        raise OutboundMessageError("keystore must be a Keystore")
    if not isinstance(unlocked, UnlockedKeyMaterial):
        raise OutboundMessageError("unlocked key material is invalid")
    if not isinstance(peer_keys, PeerPublicKeys):
        raise OutboundMessageError("peer public keys are invalid")
    sender_id = keystore.identity.username
    recipient_id = peer_keys.username
    resolved_message_id = str(uuid.uuid4()) if message_id is None else message_id
    resolved_timestamp = (
        time.time_ns() // 1_000_000 if timestamp is None else timestamp
    )
    try:
        recipient_rsa_key, _ = load_peer_key_objects(peer_keys)
        encrypted = encrypt_message(
            plaintext,
            sender_id=sender_id,
            recipient_id=recipient_id,
            message_id=resolved_message_id,
            counter=counter,
            timestamp=resolved_timestamp,
            recipient_public_key=recipient_rsa_key,
        )
        unsigned = MessageEnvelope(
            version=PROTOCOL_VERSION,
            sender_id=sender_id,
            recipient_id=recipient_id,
            message_id=resolved_message_id,
            counter=counter,
            timestamp=resolved_timestamp,
            nonce=encrypted.nonce,
            wrapped_key=encrypted.wrapped_key,
            ciphertext=encrypted.ciphertext,
            tag=encrypted.tag,
            signature=encode_b64url(b"\x00" * SIGNATURE_SIZE),
            sender_key_id=keystore.ed25519.key_id,
            recipient_key_id=peer_keys.rsa_key_id,
        )
        return sign_envelope(unsigned, unlocked.ed25519_private_key)
    except (
        KeyExchangeError,
        EnvelopeValidationError,
        HybridEncryptionError,
        EnvelopeSignatureError,
    ):
        raise OutboundMessageError("could not encrypt and sign message") from None


__all__ = ["OutboundMessageError", "build_signed_envelope"]

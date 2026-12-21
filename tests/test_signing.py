"""Tests for deterministic Ed25519 envelope signing (Issue #10)."""

from __future__ import annotations

from dataclasses import replace

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from securechat.crypto.signing import (
    EnvelopeSignatureError,
    sign_envelope,
    verify_envelope,
)
from securechat.protocol.envelope import (
    MessageEnvelope,
    decode_b64url,
    encode_b64url,
)

MESSAGE_ID = "550e8400-e29b-41d4-a716-446655440000"
OTHER_MESSAGE_ID = "123e4567-e89b-42d3-a456-426614174000"
TIMESTAMP = 1765929600000
SIGNATURE_PLACEHOLDER = encode_b64url(b"\x00" * 64)
SIGNED_FIELDS = {
    "sender_id": "mallory",
    "recipient_id": "eve",
    "message_id": OTHER_MESSAGE_ID,
    "counter": 1,
    "timestamp": TIMESTAMP + 1,
    "nonce": encode_b64url(b"\x11" * 12),
    "wrapped_key": encode_b64url(b"\x22" * 384),
    "ciphertext": encode_b64url(b"different ciphertext"),
    "tag": encode_b64url(b"\x33" * 16),
    "sender_key_id": "c" * 64,
    "recipient_key_id": "d" * 64,
}


def _envelope(**overrides: object) -> MessageEnvelope:
    data: dict[str, object] = {
        "version": 1,
        "sender_id": "alice",
        "recipient_id": "bob",
        "message_id": MESSAGE_ID,
        "counter": 0,
        "timestamp": TIMESTAMP,
        "nonce": encode_b64url(b"\x01" * 12),
        "wrapped_key": encode_b64url(b"\x02" * 384),
        "ciphertext": encode_b64url(b"ciphertext-bytes"),
        "tag": encode_b64url(b"\x03" * 16),
        "signature": SIGNATURE_PLACEHOLDER,
        "sender_key_id": "a" * 64,
        "recipient_key_id": "b" * 64,
    }
    data.update(overrides)
    return MessageEnvelope.from_dict(data)


@pytest.fixture(scope="module")
def sender_private_key() -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.generate()


@pytest.fixture(scope="module")
def sender_public_key(
    sender_private_key: ed25519.Ed25519PrivateKey,
) -> ed25519.Ed25519PublicKey:
    return sender_private_key.public_key()


@pytest.fixture(scope="module")
def other_public_key() -> ed25519.Ed25519PublicKey:
    return ed25519.Ed25519PrivateKey.generate().public_key()


def test_sign_and_verify_round_trip(
    sender_private_key: ed25519.Ed25519PrivateKey,
    sender_public_key: ed25519.Ed25519PublicKey,
) -> None:
    unsigned = _envelope()
    signed = sign_envelope(unsigned, sender_private_key)

    assert unsigned.signature == SIGNATURE_PLACEHOLDER
    assert signed.signature != SIGNATURE_PLACEHOLDER
    assert signed != unsigned
    assert len(decode_b64url(signed.signature, field="signature")) == 64
    assert verify_envelope(signed, sender_public_key) is True
    assert verify_envelope(signed.to_dict(), sender_public_key) is True
    assert verify_envelope(MessageEnvelope.from_json(signed.to_json()), sender_public_key) is True


def test_verification_does_not_mutate_input_mapping(
    sender_private_key: ed25519.Ed25519PrivateKey,
    sender_public_key: ed25519.Ed25519PublicKey,
) -> None:
    signed = sign_envelope(_envelope(), sender_private_key)
    data = signed.to_dict()
    snapshot = dict(data)
    assert verify_envelope(data, sender_public_key) is True
    assert data == snapshot


def test_signature_is_deterministic_for_identical_canonical_input(
    sender_private_key: ed25519.Ed25519PrivateKey,
) -> None:
    first = sign_envelope(_envelope(), sender_private_key)
    second = sign_envelope(_envelope(), sender_private_key)

    assert first.signature == second.signature

    different_placeholder = sign_envelope(
        _envelope(signature=encode_b64url(b"\x01" * 64)),
        sender_private_key,
    )
    assert different_placeholder.signature == first.signature

    changed_context = sign_envelope(_envelope(counter=1), sender_private_key)
    assert changed_context.signature != first.signature


@pytest.mark.parametrize(("field", "value"), SIGNED_FIELDS.items())
def test_tampering_any_signed_field_fails(
    sender_private_key: ed25519.Ed25519PrivateKey,
    sender_public_key: ed25519.Ed25519PublicKey,
    field: str,
    value: object,
) -> None:
    signed = sign_envelope(_envelope(), sender_private_key)
    tampered = replace(signed, **{field: value})
    assert tampered != signed
    assert verify_envelope(tampered, sender_public_key) is False


def test_tampered_version_and_malformed_mappings_fail(
    sender_private_key: ed25519.Ed25519PrivateKey,
    sender_public_key: ed25519.Ed25519PublicKey,
) -> None:
    signed = sign_envelope(_envelope(), sender_private_key)
    data = signed.to_dict()

    bad_version = {**data, "version": 2}
    assert verify_envelope(bad_version, sender_public_key) is False

    missing_field = dict(data)
    del missing_field["tag"]
    assert verify_envelope(missing_field, sender_public_key) is False

    extra_field = {**data, "plaintext": "unexpected"}
    assert verify_envelope(extra_field, sender_public_key) is False

    assert verify_envelope({"signature": "!!!!"}, sender_public_key) is False
    assert verify_envelope(None, sender_public_key) is False  # type: ignore[arg-type]


def test_wrong_sender_public_key_fails(
    sender_private_key: ed25519.Ed25519PrivateKey,
    other_public_key: ed25519.Ed25519PublicKey,
) -> None:
    signed = sign_envelope(_envelope(), sender_private_key)
    assert verify_envelope(signed, other_public_key) is False


def test_corrupted_signature_fails(
    sender_private_key: ed25519.Ed25519PrivateKey,
    sender_public_key: ed25519.Ed25519PublicKey,
) -> None:
    signed = sign_envelope(_envelope(), sender_private_key)
    raw_signature = bytearray(decode_b64url(signed.signature, field="signature"))
    raw_signature[0] ^= 0x01
    corrupted = replace(signed, signature=encode_b64url(bytes(raw_signature)))

    assert verify_envelope(corrupted, sender_public_key) is False

    data = signed.to_dict()
    assert (
        verify_envelope(
            {**data, "signature": encode_b64url(b"\x00" * 63)},
            sender_public_key,
        )
        is False
    )
    assert verify_envelope({**data, "signature": "!!!!"}, sender_public_key) is False


def test_non_ed25519_keys_are_rejected(
    sender_private_key: ed25519.Ed25519PrivateKey,
    sender_public_key: ed25519.Ed25519PublicKey,
) -> None:
    signed = sign_envelope(_envelope(), sender_private_key)

    with pytest.raises(EnvelopeSignatureError):
        sign_envelope(_envelope(), object())  # type: ignore[arg-type]

    assert verify_envelope(signed, object()) is False  # type: ignore[arg-type]

    assert verify_envelope(signed, sender_public_key) is True

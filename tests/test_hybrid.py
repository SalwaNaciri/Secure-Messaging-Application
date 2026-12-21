"""Tests for hybrid AES-256-GCM + RSA-OAEP encryption (Issue #9)."""

from __future__ import annotations

from dataclasses import replace

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from securechat.crypto.hybrid import (
    AES_KEY_SIZE,
    NONCE_SIZE,
    HybridCiphertext,
    HybridDecryptionError,
    decrypt_message,
    encrypt_message,
)
from securechat.protocol.envelope import MessageEnvelope, decode_b64url, encode_b64url

MESSAGE_ID = "550e8400-e29b-41d4-a716-446655440000"
OTHER_MESSAGE_ID = "123e4567-e89b-42d3-a456-426614174000"
TIMESTAMP = 1765929600000
AAD = {
    "sender_id": "alice",
    "recipient_id": "bob",
    "message_id": MESSAGE_ID,
    "counter": 0,
    "timestamp": TIMESTAMP,
}


@pytest.fixture(scope="module")
def recipient_private_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


@pytest.fixture(scope="module")
def recipient_public_key(recipient_private_key: rsa.RSAPrivateKey) -> rsa.RSAPublicKey:
    return recipient_private_key.public_key()


@pytest.fixture(scope="module")
def other_private_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def _oaep_padding() -> padding.OAEP:
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def _encrypt(
    public_key: rsa.RSAPublicKey,
    plaintext: str | bytes = b"hello bob",
    **aad_overrides: object,
) -> HybridCiphertext:
    aad = {**AAD, **aad_overrides}
    return encrypt_message(plaintext, **aad, recipient_public_key=public_key)  # type: ignore[arg-type]


def _unwrap_key(ciphertext: HybridCiphertext, private_key: rsa.RSAPrivateKey) -> bytes:
    wrapped = decode_b64url(ciphertext.wrapped_key, field="wrapped_key")
    return private_key.decrypt(wrapped, _oaep_padding())


def _tamper(value: str, index: int = 0) -> str:
    raw = bytearray(decode_b64url(value))
    raw[index] ^= 0x01
    return encode_b64url(bytes(raw))


def test_round_trip_with_right_key_and_aad(
    recipient_public_key: rsa.RSAPublicKey,
    recipient_private_key: rsa.RSAPrivateKey,
) -> None:
    message = "Hello, Bob — this is secret."
    ciphertext = _encrypt(recipient_public_key, message)
    assert decrypt_message(
        ciphertext, **AAD, recipient_private_key=recipient_private_key
    ) == message.encode("utf-8")

    binary = b"\x00\xffbinary plaintext\x10"
    encrypted_binary = _encrypt(recipient_public_key, binary)
    assert (
        decrypt_message(encrypted_binary, **AAD, recipient_private_key=recipient_private_key)
        == binary
    )


def test_decrypt_accepts_message_envelope_fields(
    recipient_public_key: rsa.RSAPublicKey,
    recipient_private_key: rsa.RSAPrivateKey,
) -> None:
    ciphertext = _encrypt(recipient_public_key, b"from envelope")
    envelope = MessageEnvelope(
        version=1,
        signature=encode_b64url(b"\x00" * 64),
        sender_key_id="a" * 64,
        recipient_key_id="b" * 64,
        **AAD,
        **ciphertext.to_dict(),
    )
    assert (
        decrypt_message(envelope, **AAD, recipient_private_key=recipient_private_key)
        == b"from envelope"
    )


def test_repeated_encryptions_use_fresh_keys_and_nonces(
    recipient_public_key: rsa.RSAPublicKey,
    recipient_private_key: rsa.RSAPrivateKey,
) -> None:
    first = _encrypt(recipient_public_key, b"same message")
    second = _encrypt(recipient_public_key, b"same message")

    first_nonce = decode_b64url(first.nonce, field="nonce")
    second_nonce = decode_b64url(second.nonce, field="nonce")
    assert len(first_nonce) == NONCE_SIZE
    assert first_nonce != second_nonce
    assert first.ciphertext != second.ciphertext
    assert first.tag != second.tag
    assert first.wrapped_key != second.wrapped_key

    first_aes_key = _unwrap_key(first, recipient_private_key)
    second_aes_key = _unwrap_key(second, recipient_private_key)
    assert len(first_aes_key) == AES_KEY_SIZE
    assert len(second_aes_key) == AES_KEY_SIZE
    assert first_aes_key != second_aes_key

    nonces = {
        decode_b64url(_encrypt(recipient_public_key, b"same message").nonce, field="nonce")
        for _ in range(12)
    }
    assert len(nonces) == 12


def test_decrypt_with_wrong_private_key_fails(
    recipient_public_key: rsa.RSAPublicKey,
    other_private_key: rsa.RSAPrivateKey,
) -> None:
    ciphertext = _encrypt(recipient_public_key, b"secret")
    with pytest.raises(HybridDecryptionError, match="decryption failed"):
        decrypt_message(ciphertext, **AAD, recipient_private_key=other_private_key)


@pytest.mark.parametrize(
    "field",
    ["ciphertext", "nonce", "tag", "wrapped_key"],
)
def test_tampered_ciphertext_fields_fail(
    recipient_public_key: rsa.RSAPublicKey,
    recipient_private_key: rsa.RSAPrivateKey,
    field: str,
) -> None:
    ciphertext = _encrypt(recipient_public_key, b"secret")
    tampered = replace(ciphertext, **{field: _tamper(getattr(ciphertext, field))})
    assert tampered != ciphertext
    with pytest.raises(HybridDecryptionError, match="decryption failed"):
        decrypt_message(tampered, **AAD, recipient_private_key=recipient_private_key)


@pytest.mark.parametrize(
    "overrides",
    [
        {"sender_id": "mallory"},
        {"recipient_id": "eve"},
        {"message_id": OTHER_MESSAGE_ID},
        {"counter": 1},
        {"timestamp": TIMESTAMP + 1},
        {"sender_id": "bob", "recipient_id": "alice"},
    ],
)
def test_tampered_or_swapped_aad_fields_fail(
    recipient_public_key: rsa.RSAPublicKey,
    recipient_private_key: rsa.RSAPrivateKey,
    overrides: dict[str, object],
) -> None:
    ciphertext = _encrypt(recipient_public_key, b"context-bound secret")
    aad = {**AAD, **overrides}
    with pytest.raises(HybridDecryptionError, match="authentication failed"):
        decrypt_message(
            ciphertext,
            **aad,
            recipient_private_key=recipient_private_key,  # type: ignore[arg-type]
        )

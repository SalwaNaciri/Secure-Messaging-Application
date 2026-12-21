"""Tests for the envelope model and canonical serialization (Issue #6)."""

from __future__ import annotations

import hashlib
import json
import uuid

import pytest

from securechat.protocol.envelope import (
    ENVELOPE_FIELDS,
    PROTOCOL_VERSION,
    EnvelopeValidationError,
    MessageEnvelope,
    aad_bytes,
    canonical_aad,
    canonical_json,
    decode_b64url,
    encode_b64url,
    key_id_from_spki_der,
    signing_bytes,
)

KEY_ID_A = "a" * 64
KEY_ID_B = "b" * 64
MESSAGE_ID = "550e8400-e29b-41d4-a716-446655440000"
TIMESTAMP = 1765929600000


def _envelope_data(**overrides: object) -> dict[str, object]:
    data: dict[str, object] = {
        "version": PROTOCOL_VERSION,
        "sender_id": "alice",
        "recipient_id": "bob",
        "message_id": MESSAGE_ID,
        "counter": 0,
        "timestamp": TIMESTAMP,
        "nonce": encode_b64url(b"\x01" * 12),
        "wrapped_key": encode_b64url(b"\x02" * 384),
        "ciphertext": encode_b64url(b"ciphertext-bytes"),
        "tag": encode_b64url(b"\x03" * 16),
        "signature": encode_b64url(b"\x04" * 64),
        "sender_key_id": KEY_ID_A,
        "recipient_key_id": KEY_ID_B,
    }
    data.update(overrides)
    return data


def _envelope(**overrides: object) -> MessageEnvelope:
    return MessageEnvelope.from_dict(_envelope_data(**overrides))


def test_envelope_has_exact_thirteen_fields() -> None:
    assert len(ENVELOPE_FIELDS) == 13
    assert set(_envelope().to_dict()) == set(ENVELOPE_FIELDS)


def test_round_trip_json_is_canonical_and_valid() -> None:
    env = _envelope()
    encoded = env.to_json()
    assert encoded == canonical_json(env.to_dict())
    assert " " not in encoded
    parsed = MessageEnvelope.from_json(encoded)
    assert parsed == env
    assert MessageEnvelope.from_json(encoded.encode("utf-8")) == env


def test_canonical_json_sorts_keys_and_has_no_whitespace() -> None:
    assert canonical_json({"b": 1, "a": 2}) == '{"a":2,"b":1}'
    assert canonical_json({"x": "é"}) == '{"x":"é"}'


def test_signing_bytes_exclude_signature_but_cover_all_other_fields() -> None:
    env = _envelope()
    signed = signing_bytes(env)
    assert b'"signature"' not in signed
    assert signed == canonical_json(
        {field: getattr(env, field) for field in ENVELOPE_FIELDS if field != "signature"}
    ).encode("utf-8")

    changed_signature = _envelope(signature=encode_b64url(b"\x05" * 64))
    assert signing_bytes(changed_signature) == signed

    for field, value in {
        "version": 2,
        "sender_id": "mallory",
        "recipient_id": "eve",
        "message_id": str(uuid.UUID("123e4567-e89b-42d3-a456-426614174000")),
        "counter": 1,
        "timestamp": TIMESTAMP + 1,
        "nonce": encode_b64url(b"\x06" * 12),
        "wrapped_key": encode_b64url(b"\x07" * 384),
        "ciphertext": encode_b64url(b"other"),
        "tag": encode_b64url(b"\x08" * 16),
        "sender_key_id": "c" * 64,
        "recipient_key_id": "d" * 64,
    }.items():
        if field == "version":
            with pytest.raises(EnvelopeValidationError):
                _envelope(**{field: value})
        else:
            assert signing_bytes(_envelope(**{field: value})) != signed


def test_canonical_aad_exact_bytes_and_binds_five_fields() -> None:
    env = _envelope()
    expected = (
        b'{"counter":0,"message_id":"550e8400-e29b-41d4-a716-446655440000",'
        b'"recipient_id":"bob","sender_id":"alice","timestamp":1765929600000}'
    )
    assert (
        canonical_aad(
            sender_id="alice",
            recipient_id="bob",
            message_id=MESSAGE_ID,
            counter=0,
            timestamp=TIMESTAMP,
        )
        == expected
    )
    assert aad_bytes(env) == expected

    for overrides in (
        {"sender_id": "mallory"},
        {"recipient_id": "eve"},
        {"message_id": str(uuid.uuid4())},
        {"counter": 1},
        {"timestamp": TIMESTAMP + 1},
    ):
        assert aad_bytes(_envelope(**overrides)) != expected

    for overrides in (
        {"ciphertext": encode_b64url(b"changed")},
        {"tag": encode_b64url(b"\x09" * 16)},
        {"nonce": encode_b64url(b"\x0a" * 12)},
        {"version": PROTOCOL_VERSION},
    ):
        assert aad_bytes(_envelope(**overrides)) == expected


def test_aad_does_not_include_signature_or_ciphertext_fields() -> None:
    env = _envelope()
    aad = aad_bytes(env)
    assert b"ciphertext" not in aad
    assert b"signature" not in aad
    assert b"nonce" not in aad
    assert b"wrapped_key" not in aad


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("version", 2),
        ("version", True),
        ("sender_id", ""),
        ("sender_id", "bad user"),
        ("sender_id", "x" * 65),
        ("recipient_id", "bad/user"),
        ("message_id", "not-a-uuid"),
        ("message_id", MESSAGE_ID.upper()),
        ("message_id", "123e4567-e89b-12d3-a456-426614174000"),
        ("counter", -1),
        ("counter", True),
        ("timestamp", 0),
        ("timestamp", 2**53),
        ("nonce", encode_b64url(b"\x01" * 11)),
        ("nonce", encode_b64url(b"\x01" * 12) + "="),
        ("nonce", "!!!!"),
        ("wrapped_key", encode_b64url(b"\x01" * 383)),
        ("tag", encode_b64url(b"\x01" * 15)),
        ("signature", encode_b64url(b"\x01" * 63)),
        ("sender_key_id", "A" * 64),
        ("sender_key_id", "a" * 63),
        ("recipient_key_id", "not-a-key-id"),
        ("ciphertext", 123),
    ],
)
def test_invalid_fields_are_rejected(field: str, value: object) -> None:
    with pytest.raises(EnvelopeValidationError):
        _envelope(**{field: value})


def test_unknown_missing_and_duplicate_json_fields_are_rejected() -> None:
    data = _envelope_data()
    missing = dict(data)
    del missing["tag"]
    with pytest.raises(EnvelopeValidationError, match="missing fields"):
        MessageEnvelope.from_dict(missing)

    extra = dict(data, plaintext="secret")
    with pytest.raises(EnvelopeValidationError, match="unexpected fields"):
        MessageEnvelope.from_dict(extra)

    duplicate = json.dumps(data)[:-1] + ',"sender_id":"mallory"}'
    with pytest.raises(EnvelopeValidationError, match="duplicate JSON field"):
        MessageEnvelope.from_json(duplicate)

    with pytest.raises(EnvelopeValidationError):
        MessageEnvelope.from_json("[]")


def test_base64url_helpers_are_strict() -> None:
    raw = b"\xfb\xff\x00hello"
    encoded = encode_b64url(raw)
    assert "=" not in encoded
    assert decode_b64url(encoded, field="test") == raw
    assert encode_b64url(b"") == ""
    assert decode_b64url("", field="test") == b""

    with pytest.raises(EnvelopeValidationError):
        decode_b64url("abcd=", field="test")
    with pytest.raises(EnvelopeValidationError):
        decode_b64url("a+b/", field="test")


def test_key_id_is_sha256_of_spki_der() -> None:
    der = b"fake-der-encoding"
    expected = hashlib.sha256(der).hexdigest()
    assert key_id_from_spki_der(der) == expected
    assert len(key_id_from_spki_der(der)) == 64
    with pytest.raises(EnvelopeValidationError):
        key_id_from_spki_der(b"")

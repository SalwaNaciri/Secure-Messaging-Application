"""Tests for building encrypted and signed outbound envelopes."""

from __future__ import annotations

import time
import uuid

import pytest

from securechat.crypto.hybrid import HybridDecryptionError, decrypt_message
from securechat.crypto.signing import verify_envelope
from securechat.fingerprints import PeerPublicKeys
from securechat.key_exchange import load_peer_key_objects
from securechat.keystore import (
    Keystore,
    UnlockedKeyMaterial,
    generate_keystore,
    unlock_keystore,
)
from securechat.sending import OutboundMessageError, build_signed_envelope

PASSPHRASE = "keystore passphrase"
MESSAGE_ID = "550e8400-e29b-41d4-a716-446655440000"
TIMESTAMP = 1765929600000


@pytest.fixture(scope="module")
def alice_keystore() -> Keystore:
    return generate_keystore(
        "alice",
        PASSPHRASE,
        time_cost=1,
        memory_cost_kib=8192,
        parallelism=1,
        created_at=1,
    )


@pytest.fixture(scope="module")
def bob_keystore() -> Keystore:
    return generate_keystore(
        "bob",
        PASSPHRASE,
        time_cost=1,
        memory_cost_kib=8192,
        parallelism=1,
        created_at=1,
    )


@pytest.fixture(scope="module")
def alice_unlocked(alice_keystore: Keystore) -> UnlockedKeyMaterial:
    return unlock_keystore(alice_keystore, PASSPHRASE)


@pytest.fixture(scope="module")
def bob_unlocked(bob_keystore: Keystore) -> UnlockedKeyMaterial:
    return unlock_keystore(bob_keystore, PASSPHRASE)


@pytest.fixture(scope="module")
def bob_peer_keys(bob_keystore: Keystore) -> PeerPublicKeys:
    return PeerPublicKeys.from_keystore(bob_keystore)


def test_build_signed_envelope_round_trips_and_verifies(
    alice_keystore: Keystore,
    alice_unlocked: UnlockedKeyMaterial,
    bob_keystore: Keystore,
    bob_unlocked: UnlockedKeyMaterial,
    bob_peer_keys: PeerPublicKeys,
) -> None:
    envelope = build_signed_envelope(
        keystore=alice_keystore,
        unlocked=alice_unlocked,
        peer_keys=bob_peer_keys,
        plaintext="hello bob",
        counter=7,
        message_id=MESSAGE_ID,
        timestamp=TIMESTAMP,
    )
    assert envelope.sender_id == "alice"
    assert envelope.recipient_id == "bob"
    assert envelope.message_id == MESSAGE_ID
    assert envelope.counter == 7
    assert envelope.timestamp == TIMESTAMP
    assert envelope.sender_key_id == alice_keystore.ed25519.key_id
    assert envelope.recipient_key_id == bob_keystore.rsa.key_id
    _, alice_ed_public = load_peer_key_objects(PeerPublicKeys.from_keystore(alice_keystore))
    assert verify_envelope(envelope, alice_ed_public) is True
    plaintext = decrypt_message(
        envelope,
        sender_id="alice",
        recipient_id="bob",
        message_id=MESSAGE_ID,
        counter=7,
        timestamp=TIMESTAMP,
        recipient_private_key=bob_unlocked.rsa_private_key,
    )
    assert plaintext == b"hello bob"


def test_build_signed_envelope_defaults_to_uuid4_and_millisecond_timestamp(
    alice_keystore: Keystore,
    alice_unlocked: UnlockedKeyMaterial,
    bob_peer_keys: PeerPublicKeys,
) -> None:
    before = time.time_ns() // 1_000_000
    envelope = build_signed_envelope(
        keystore=alice_keystore,
        unlocked=alice_unlocked,
        peer_keys=bob_peer_keys,
        plaintext="hello",
        counter=0,
    )
    after = time.time_ns() // 1_000_000
    parsed = uuid.UUID(envelope.message_id)
    assert parsed.version == 4
    assert str(parsed) == envelope.message_id
    assert before <= envelope.timestamp <= after


def test_ciphertext_is_bound_to_envelope_context(
    alice_keystore: Keystore,
    alice_unlocked: UnlockedKeyMaterial,
    bob_unlocked: UnlockedKeyMaterial,
    bob_peer_keys: PeerPublicKeys,
) -> None:
    envelope = build_signed_envelope(
        keystore=alice_keystore,
        unlocked=alice_unlocked,
        peer_keys=bob_peer_keys,
        plaintext="bound message",
        counter=3,
        message_id=MESSAGE_ID,
        timestamp=TIMESTAMP,
    )
    with pytest.raises(HybridDecryptionError):
        decrypt_message(
            envelope,
            sender_id="alice",
            recipient_id="carol",
            message_id=MESSAGE_ID,
            counter=3,
            timestamp=TIMESTAMP,
            recipient_private_key=bob_unlocked.rsa_private_key,
        )


def test_build_signed_envelope_rejects_invalid_inputs(
    alice_keystore: Keystore,
    alice_unlocked: UnlockedKeyMaterial,
    bob_peer_keys: PeerPublicKeys,
) -> None:
    with pytest.raises(OutboundMessageError):
        build_signed_envelope(
            keystore=object(),  # type: ignore[arg-type]
            unlocked=alice_unlocked,
            peer_keys=bob_peer_keys,
            plaintext="hello",
            counter=0,
        )
    with pytest.raises(OutboundMessageError):
        build_signed_envelope(
            keystore=alice_keystore,
            unlocked=alice_unlocked,
            peer_keys=bob_peer_keys,
            plaintext=object(),  # type: ignore[arg-type]
            counter=0,
        )

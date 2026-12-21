"""Tests for peer public-key fingerprints (Issue #14)."""

from __future__ import annotations

import re
from dataclasses import replace

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from securechat.fingerprints import (
    FINGERPRINT_HEX_LENGTH,
    FingerprintError,
    PeerPublicKeys,
    compute_fingerprint,
)
from securechat.keystore import generate_keystore

FAST_KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1}


@pytest.fixture(scope="module")
def rsa_private_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


@pytest.fixture(scope="module")
def other_rsa_private_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


@pytest.fixture(scope="module")
def ed25519_private_key() -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.generate()


def _peer_keys(
    username: str,
    rsa_private_key: rsa.RSAPrivateKey,
    ed25519_private_key: ed25519.Ed25519PrivateKey,
) -> PeerPublicKeys:
    return PeerPublicKeys.from_public_keys(
        username,
        rsa_public_key=rsa_private_key.public_key(),
        ed25519_public_key=ed25519_private_key.public_key(),
    )


def test_fingerprint_is_deterministic_and_covers_both_keys_and_identity(
    rsa_private_key: rsa.RSAPrivateKey,
    other_rsa_private_key: rsa.RSAPrivateKey,
    ed25519_private_key: ed25519.Ed25519PrivateKey,
) -> None:
    first = _peer_keys("bob", rsa_private_key, ed25519_private_key)
    second = _peer_keys("bob", rsa_private_key, ed25519_private_key)

    assert first == second
    fingerprint = compute_fingerprint(first)
    assert fingerprint == first.fingerprint()
    assert len(fingerprint) == FINGERPRINT_HEX_LENGTH
    assert re.fullmatch(r"[0-9a-f]{64}", fingerprint)
    assert compute_fingerprint(PeerPublicKeys.from_dict(first.to_dict())) == fingerprint

    changed_rsa = _peer_keys("bob", other_rsa_private_key, ed25519_private_key)
    assert compute_fingerprint(changed_rsa) != fingerprint

    changed_ed25519 = _peer_keys(
        "bob",
        rsa_private_key,
        ed25519.Ed25519PrivateKey.generate(),
    )
    assert compute_fingerprint(changed_ed25519) != fingerprint

    changed_identity = _peer_keys("carol", rsa_private_key, ed25519_private_key)
    assert compute_fingerprint(changed_identity) != fingerprint

    changed_both = _peer_keys(
        "bob",
        other_rsa_private_key,
        ed25519.Ed25519PrivateKey.generate(),
    )
    assert compute_fingerprint(changed_both) != fingerprint


def test_peer_keys_from_keystore_uses_key_ids_and_validates_material() -> None:
    keystore = generate_keystore("alice", "test-passphrase", **FAST_KDF)
    peer_keys = PeerPublicKeys.from_keystore(keystore)

    assert peer_keys.username == "alice"
    assert peer_keys.rsa_key_id == keystore.rsa.key_id
    assert peer_keys.rsa_public_key == keystore.rsa.public_key
    assert peer_keys.ed25519_key_id == keystore.ed25519.key_id
    assert peer_keys.ed25519_public_key == keystore.ed25519.public_key
    assert len(peer_keys.fingerprint()) == FINGERPRINT_HEX_LENGTH


def test_peer_keys_validation_rejects_mismatched_or_malformed_fields(
    rsa_private_key: rsa.RSAPrivateKey,
    other_rsa_private_key: rsa.RSAPrivateKey,
    ed25519_private_key: ed25519.Ed25519PrivateKey,
) -> None:
    keys = _peer_keys("bob", rsa_private_key, ed25519_private_key)

    with pytest.raises(FingerprintError):
        replace(keys, rsa_key_id="0" * 64)
    with pytest.raises(FingerprintError):
        replace(keys, ed25519_key_id="0" * 64)

    other = _peer_keys(
        "bob",
        other_rsa_private_key,
        ed25519.Ed25519PrivateKey.generate(),
    )
    with pytest.raises(FingerprintError):
        replace(keys, rsa_public_key=other.rsa_public_key)
    with pytest.raises(FingerprintError):
        replace(keys, ed25519_public_key=other.ed25519_public_key)

    with pytest.raises(FingerprintError):
        replace(keys, rsa_public_key="not-base64!")
    with pytest.raises(FingerprintError):
        replace(keys, rsa_public_key="AAAA")
    with pytest.raises(FingerprintError):
        replace(keys, username="bad/user")

    with pytest.raises(FingerprintError):
        replace(
            keys,
            rsa_public_key=keys.ed25519_public_key,
            rsa_key_id=keys.ed25519_key_id,
        )

    missing = keys.to_dict()
    del missing["ed25519_key_id"]
    with pytest.raises(FingerprintError, match="missing fields"):
        PeerPublicKeys.from_dict(missing)

    extra = {**keys.to_dict(), "private_key": "never"}
    with pytest.raises(FingerprintError, match="unexpected fields"):
        PeerPublicKeys.from_dict(extra)


def test_fingerprint_requires_valid_peer_key_bundle() -> None:
    with pytest.raises(FingerprintError):
        compute_fingerprint(object())  # type: ignore[arg-type]

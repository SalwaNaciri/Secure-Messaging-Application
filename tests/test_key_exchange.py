"""Tests for public-key format conversion with the relay server."""

from __future__ import annotations

import base64
from collections.abc import Callable

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from securechat.fingerprints import PeerPublicKeys
from securechat.key_exchange import (
    KeyExchangeError,
    load_peer_key_objects,
    peer_keys_from_server,
    server_key_payload,
)
from securechat.keystore import Keystore, generate_keystore
from securechat.protocol.envelope import decode_b64url


@pytest.fixture(scope="module")
def keystore() -> Keystore:
    return generate_keystore(
        "alice",
        "keystore passphrase",
        time_cost=1,
        memory_cost_kib=8192,
        parallelism=1,
        created_at=1,
    )


def _payload(keystore: Keystore, *, username: str = "alice") -> dict[str, object]:
    payload: dict[str, object] = {
        "username": username,
        **server_key_payload(keystore),
        "updated_at": 123,
    }
    return payload


def test_server_key_payload_uses_expected_wire_formats(keystore: Keystore) -> None:
    payload = server_key_payload(keystore)
    assert set(payload) == {"rsa_public_pem", "ed25519_public_b64"}
    rsa_key = serialization.load_pem_public_key(payload["rsa_public_pem"].encode("ascii"))
    assert isinstance(rsa_key, rsa.RSAPublicKey)
    assert rsa_key.key_size == 3072
    raw_ed = base64.b64decode(payload["ed25519_public_b64"], validate=True)
    assert len(raw_ed) == 32


def test_peer_keys_from_server_round_trips_keystore(keystore: Keystore) -> None:
    peer = peer_keys_from_server("alice", _payload(keystore))
    assert peer == PeerPublicKeys.from_keystore(keystore)


def test_load_peer_key_objects_returns_matching_public_keys(keystore: Keystore) -> None:
    peer = PeerPublicKeys.from_keystore(keystore)
    rsa_key, ed_key = load_peer_key_objects(peer)
    assert isinstance(rsa_key, rsa.RSAPublicKey)
    assert isinstance(ed_key, ed25519.Ed25519PublicKey)
    original_rsa = serialization.load_der_public_key(
        decode_b64url(keystore.rsa.public_key, field="rsa_public_key")
    )
    original_ed = serialization.load_der_public_key(
        decode_b64url(keystore.ed25519.public_key, field="ed25519_public_key")
    )
    assert (
        rsa_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        == original_rsa.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    )
    assert (
        ed_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        == original_ed.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    )


def test_server_key_payload_rejects_invalid_keystore_type() -> None:
    with pytest.raises(KeyExchangeError):
        server_key_payload(object())  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "mutate",
    [
        lambda payload: payload.update(username="bob"),
        lambda payload: payload.pop("username"),
        lambda payload: payload.pop("rsa_public_pem"),
        lambda payload: payload.update(rsa_public_pem="not a pem"),
        lambda payload: payload.update(ed25519_public_b64="not base64!"),
        lambda payload: payload.update(ed25519_public_b64=base64.b64encode(b"short").decode()),
    ],
)
def test_peer_keys_from_server_rejects_invalid_payload(
    keystore: Keystore,
    mutate: Callable[[dict[str, object]], object],
) -> None:
    payload = _payload(keystore)
    mutate(payload)
    with pytest.raises(KeyExchangeError):
        peer_keys_from_server("alice", payload)


def test_peer_keys_from_server_rejects_non_rsa_pem(keystore: Keystore) -> None:
    ed_pem = (
        ed25519.Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )
    payload = _payload(keystore)
    payload["rsa_public_pem"] = ed_pem
    with pytest.raises(KeyExchangeError):
        peer_keys_from_server("alice", payload)


def test_peer_keys_from_server_rejects_wrong_rsa_size(keystore: Keystore) -> None:
    small_rsa_pem = (
        rsa.generate_private_key(public_exponent=65537, key_size=2048)
        .public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )
    payload = _payload(keystore)
    payload["rsa_public_pem"] = small_rsa_pem
    with pytest.raises(KeyExchangeError):
        peer_keys_from_server("alice", payload)


def test_peer_keys_from_server_rejects_non_mapping(keystore: Keystore) -> None:
    with pytest.raises(KeyExchangeError):
        peer_keys_from_server("alice", [])  # type: ignore[arg-type]

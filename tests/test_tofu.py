"""Tests for the strict TOFU fingerprint store (Issue #14)."""

from __future__ import annotations

from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from securechat.fingerprints import PeerPublicKeys, compute_fingerprint
from securechat.tofu import (
    MAX_TOFU_STORE_BYTES,
    TOFU_SCHEMA_VERSION,
    TofuMismatchError,
    TofuRecord,
    TofuStore,
    TofuValidationError,
)


@pytest.fixture(scope="module")
def rsa_private_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


@pytest.fixture(scope="module")
def peer_keys(rsa_private_key: rsa.RSAPrivateKey) -> PeerPublicKeys:
    ed25519_private_key = ed25519.Ed25519PrivateKey.generate()
    return PeerPublicKeys.from_public_keys(
        "bob",
        rsa_public_key=rsa_private_key.public_key(),
        ed25519_public_key=ed25519_private_key.public_key(),
    )


@pytest.fixture(scope="module")
def replacement_peer_keys(
    rsa_private_key: rsa.RSAPrivateKey,
) -> PeerPublicKeys:
    replacement_ed25519 = ed25519.Ed25519PrivateKey.generate()
    return PeerPublicKeys.from_public_keys(
        "bob",
        rsa_public_key=rsa_private_key.public_key(),
        ed25519_public_key=replacement_ed25519.public_key(),
    )


def test_first_use_records_and_surfaces_fingerprint(
    peer_keys: PeerPublicKeys,
) -> None:
    store = TofuStore()
    assert len(store) == 0
    assert store.get("bob") is None

    result = store.check(peer_keys)
    expected_fingerprint = compute_fingerprint(peer_keys)
    assert result.first_use is True
    assert result.status == "first_use"
    assert result.username == "bob"
    assert result.fingerprint == expected_fingerprint
    assert result.record.fingerprint == expected_fingerprint
    assert result.record.rsa_key_id == peer_keys.rsa_key_id
    assert result.record.ed25519_key_id == peer_keys.ed25519_key_id
    assert store.get("bob") == result.record
    assert dict(store.records) == {"bob": result.record}


def test_subsequent_match_succeeds_and_persists(
    peer_keys: PeerPublicKeys,
    tmp_path: Path,
) -> None:
    path = tmp_path / "state" / "tofu.json"
    store = TofuStore()
    first = store.check(peer_keys)
    assert store.save(path) == path
    assert path.exists()

    loaded = TofuStore.load(path)
    assert loaded.get("bob") == first.record

    second = loaded.check(peer_keys)
    assert second.first_use is False
    assert second.status == "matched"
    assert second.record == first.record

    verified = loaded.verify(peer_keys)
    assert verified.first_use is False
    assert verified.record == first.record

    raw = path.read_text(encoding="utf-8")
    assert " " not in raw
    assert loaded.to_dict() == {
        "schema_version": TOFU_SCHEMA_VERSION,
        "contacts": {"bob": first.record.to_dict()},
    }


def test_mismatch_rejects_key_substitution_without_overwriting(
    peer_keys: PeerPublicKeys,
    replacement_peer_keys: PeerPublicKeys,
    tmp_path: Path,
) -> None:
    path = tmp_path / "tofu.json"
    store = TofuStore()
    first = store.check(peer_keys)
    store.save(path)
    before = path.read_bytes()

    with pytest.raises(TofuMismatchError) as exc:
        store.check(replacement_peer_keys)

    assert exc.value.username == "bob"
    assert exc.value.expected_fingerprint == first.fingerprint
    assert exc.value.actual_fingerprint == compute_fingerprint(replacement_peer_keys)
    assert store.get("bob") == first.record
    assert path.read_bytes() == before
    assert store.check(peer_keys).first_use is False

    reloaded = TofuStore.load(path)
    with pytest.raises(TofuMismatchError):
        reloaded.check(replacement_peer_keys)
    assert reloaded.get("bob") == first.record


def test_explicit_reset_allows_new_first_use(
    peer_keys: PeerPublicKeys,
    replacement_peer_keys: PeerPublicKeys,
) -> None:
    store = TofuStore()
    first = store.check(peer_keys)

    removed = store.reset("bob")
    assert removed == first.record
    assert store.get("bob") is None
    assert store.reset("bob") is None

    new_result = store.check(replacement_peer_keys)
    assert new_result.first_use is True
    assert new_result.fingerprint == compute_fingerprint(replacement_peer_keys)
    assert store.get("bob") == new_result.record
    assert store.check(replacement_peer_keys).first_use is False


def test_explicit_repin_replaces_pin_and_rejects_old_keys(
    peer_keys: PeerPublicKeys,
    replacement_peer_keys: PeerPublicKeys,
) -> None:
    store = TofuStore()
    first = store.check(peer_keys)

    pinned = store.repin(replacement_peer_keys)
    assert isinstance(pinned, TofuRecord)
    assert pinned.fingerprint == compute_fingerprint(replacement_peer_keys)
    assert pinned != first.record
    assert store.get("bob") == pinned

    matched = store.check(replacement_peer_keys)
    assert matched.first_use is False
    assert matched.record == pinned

    with pytest.raises(TofuMismatchError):
        store.check(peer_keys)


def test_missing_store_file_is_empty(tmp_path: Path) -> None:
    store = TofuStore.load(tmp_path / "missing" / "tofu.json")
    assert len(store) == 0
    assert dict(store.records) == {}


@pytest.mark.parametrize(
    "raw",
    [
        b"{not json",
        b"\xff\xfe",
        b"[]",
        b"null",
        b'{"schema_version":1,"contacts":{},"extra":1}',
        b'{"schema_version":2,"contacts":{}}',
        b'{"schema_version":true,"contacts":{}}',
        b'{"schema_version":1,"contacts":[]}',
        b'{"schema_version":1,"schema_version":1,"contacts":{}}',
        b'{"schema_version":1,"contacts":{"bob":{"username":"bob"}}}',
    ],
)
def test_corrupted_or_invalid_store_json_is_rejected(
    raw: bytes,
    tmp_path: Path,
) -> None:
    path = tmp_path / "corrupt.json"
    path.write_bytes(raw)
    with pytest.raises(TofuValidationError):
        TofuStore.load(path)


def test_oversized_store_file_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "oversized.json"
    path.write_bytes(b" " * (MAX_TOFU_STORE_BYTES + 1))
    with pytest.raises(TofuValidationError, match="maximum size"):
        TofuStore.load(path)


def test_invalid_record_fields_and_username_mismatch_are_rejected(
    peer_keys: PeerPublicKeys,
) -> None:
    store = TofuStore()
    store.check(peer_keys)
    data = store.to_dict()
    contacts = data["contacts"]
    assert isinstance(contacts, dict)
    record = contacts["bob"]
    assert isinstance(record, dict)

    missing = dict(record)
    del missing["fingerprint"]
    extra = {**record, "extra": "value"}
    wrong_username = {**record, "username": "alice"}
    bad_fingerprint_short = {**record, "fingerprint": "0" * 63}
    bad_fingerprint_upper = {**record, "fingerprint": "A" * 64}
    bad_rsa_id = {**record, "rsa_key_id": "not-a-key-id"}
    bad_ed_id = {**record, "ed25519_key_id": "0" * 63}
    wrong_key_username = {**data, "contacts": {"alice": record}}

    for bad_data in (
        {**data, "contacts": {"bob": missing}},
        {**data, "contacts": {"bob": extra}},
        {**data, "contacts": {"bob": wrong_username}},
        {**data, "contacts": {"bob": bad_fingerprint_short}},
        {**data, "contacts": {"bob": bad_fingerprint_upper}},
        {**data, "contacts": {"bob": bad_rsa_id}},
        {**data, "contacts": {"bob": bad_ed_id}},
        wrong_key_username,
    ):
        with pytest.raises(TofuValidationError):
            TofuStore.from_dict(bad_data)


def test_malformed_peer_keys_input_is_rejected() -> None:
    store = TofuStore()
    with pytest.raises(TofuValidationError):
        store.check(object())  # type: ignore[arg-type]
    with pytest.raises(TofuValidationError):
        store.repin(object())  # type: ignore[arg-type]

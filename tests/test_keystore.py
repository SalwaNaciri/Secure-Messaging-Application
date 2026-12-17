"""Tests for the keystore data model (Issue #7)."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest

from securechat.keystore import (
    AES_GCM_CIPHER,
    DEFAULT_ARGON2_MEMORY_COST_KIB,
    DEFAULT_ARGON2_PARALLELISM,
    DEFAULT_ARGON2_TIME_COST,
    DERIVED_KEY_SIZE,
    ED25519_ALGORITHM,
    KEYSTORE_SCHEMA_VERSION,
    NONCE_SIZE,
    RSA_ALGORITHM,
    SALT_SIZE,
    TAG_SIZE,
    EncryptedPrivateKey,
    IdentityMetadata,
    KdfParameters,
    KeyEntry,
    Keystore,
    KeystoreValidationError,
    default_keystore_path,
)


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _encrypted_private_key(seed: int = 1) -> EncryptedPrivateKey:
    return EncryptedPrivateKey(
        cipher=AES_GCM_CIPHER,
        nonce=_b64(bytes([seed]) * NONCE_SIZE),
        ciphertext=_b64(bytes([seed]) * 48),
        tag=_b64(bytes([seed]) * TAG_SIZE),
    )


def _key_entry(
    algorithm: str,
    der: bytes,
    seed: int = 1,
) -> KeyEntry:
    return KeyEntry(
        algorithm=algorithm,
        key_id=hashlib.sha256(der).hexdigest(),
        public_key=_b64(der),
        private_key=_encrypted_private_key(seed),
    )


def _kdf() -> KdfParameters:
    return KdfParameters(salt=_b64(b"\x01" * SALT_SIZE))


def _keystore(**overrides: object) -> Keystore:
    values: dict[str, object] = {
        "schema_version": KEYSTORE_SCHEMA_VERSION,
        "identity": IdentityMetadata(username="alice", created_at=1765929600),
        "kdf": _kdf(),
        "rsa": _key_entry(RSA_ALGORITHM, b"rsa-spki-der", seed=2),
        "ed25519": _key_entry(ED25519_ALGORITHM, b"ed25519-spki-der", seed=3),
    }
    values.update(overrides)
    return Keystore(**values)  # type: ignore[arg-type]


def test_keystore_round_trip_and_schema_shape() -> None:
    keystore = _keystore()
    raw = keystore.to_json()
    assert " " not in raw
    parsed = json.loads(raw)
    assert set(parsed) == {"schema_version", "identity", "kdf", "keys"}
    assert parsed["schema_version"] == 1
    assert parsed["identity"] == {"username": "alice", "created_at": 1765929600}
    assert parsed["kdf"] == {
        "algorithm": "argon2id",
        "salt": _b64(b"\x01" * SALT_SIZE),
        "time_cost": DEFAULT_ARGON2_TIME_COST,
        "memory_cost_kib": DEFAULT_ARGON2_MEMORY_COST_KIB,
        "parallelism": DEFAULT_ARGON2_PARALLELISM,
        "hash_len": DERIVED_KEY_SIZE,
    }
    assert set(parsed["keys"]) == {"rsa", "ed25519"}
    assert parsed["keys"]["rsa"]["algorithm"] == RSA_ALGORITHM
    assert parsed["keys"]["ed25519"]["algorithm"] == ED25519_ALGORITHM
    assert set(parsed["keys"]["rsa"]["private_key"]) == {
        "cipher",
        "nonce",
        "ciphertext",
        "tag",
    }
    assert Keystore.from_json(raw) == keystore
    assert Keystore.from_json(raw.encode("utf-8")) == keystore
    assert Keystore.from_dict(keystore.to_dict()) == keystore


def test_default_keystore_path(tmp_path: Path) -> None:
    assert default_keystore_path(tmp_path) == tmp_path / ".securechat" / "keystore.json"


def test_keystore_rejects_plaintext_or_extra_fields() -> None:
    data = _keystore().to_dict()
    assert "passphrase" not in data
    assert "private_key_plaintext" not in json.dumps(data)

    with_plaintext = dict(data)
    with_plaintext["passphrase"] = "do-not-store-this"
    with pytest.raises(KeystoreValidationError, match="unexpected fields"):
        Keystore.from_dict(with_plaintext)

    keys = dict(data["keys"])
    rsa = dict(keys["rsa"])
    rsa["private_key_plaintext"] = "secret-key-bytes"
    keys["rsa"] = rsa
    with_plaintext_key = dict(data, keys=keys)
    with pytest.raises(KeystoreValidationError, match="unexpected fields"):
        Keystore.from_dict(with_plaintext_key)


@pytest.mark.parametrize(
    ("username", "created_at"),
    [
        ("", 1),
        ("bad user", 1),
        ("x" * 65, 1),
        ("alice", 0),
        ("alice", True),
        ("alice", 2**53),
    ],
)
def test_invalid_identity_rejected(username: str, created_at: object) -> None:
    with pytest.raises(KeystoreValidationError):
        IdentityMetadata(username=username, created_at=created_at)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "overrides",
    [
        {"algorithm": "scrypt"},
        {"salt": _b64(b"\x01" * (SALT_SIZE - 1))},
        {"salt": _b64(b"\x01" * SALT_SIZE) + "="},
        {"time_cost": 0},
        {"time_cost": True},
        {"memory_cost_kib": 1024},
        {"memory_cost_kib": 2**30},
        {"parallelism": 0},
        {"hash_len": 16},
    ],
)
def test_invalid_kdf_parameters_rejected(overrides: dict[str, object]) -> None:
    values: dict[str, object] = {"salt": _b64(b"\x01" * SALT_SIZE)}
    values.update(overrides)
    with pytest.raises(KeystoreValidationError):
        KdfParameters(**values)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "overrides",
    [
        {"cipher": "aes-128-gcm"},
        {"nonce": _b64(b"\x01" * (NONCE_SIZE - 1))},
        {"nonce": _b64(b"\x01" * NONCE_SIZE) + "="},
        {"ciphertext": ""},
        {"ciphertext": "not base64url!"},
        {"tag": _b64(b"\x01" * (TAG_SIZE - 1))},
    ],
)
def test_invalid_encrypted_private_key_rejected(overrides: dict[str, object]) -> None:
    values: dict[str, object] = {
        "cipher": AES_GCM_CIPHER,
        "nonce": _b64(b"\x01" * NONCE_SIZE),
        "ciphertext": _b64(b"ciphertext"),
        "tag": _b64(b"\x01" * TAG_SIZE),
    }
    values.update(overrides)
    with pytest.raises(KeystoreValidationError):
        EncryptedPrivateKey(**values)  # type: ignore[arg-type]


def test_key_entry_validation() -> None:
    der = b"rsa-spki-der"
    key_id = hashlib.sha256(der).hexdigest()
    entry = _key_entry(RSA_ALGORITHM, der)
    assert entry.to_dict()["key_id"] == key_id

    with pytest.raises(KeystoreValidationError, match="algorithm"):
        _key_entry("rsa-1024", der)
    with pytest.raises(KeystoreValidationError, match="key_id"):
        KeyEntry(
            algorithm=RSA_ALGORITHM,
            key_id="0" * 64,
            public_key=_b64(der),
            private_key=_encrypted_private_key(),
        )
    with pytest.raises(KeystoreValidationError, match="public_key"):
        KeyEntry(
            algorithm=RSA_ALGORITHM,
            key_id=key_id,
            public_key=_b64(b""),
            private_key=_encrypted_private_key(),
        )
    with pytest.raises(KeystoreValidationError, match="private_key"):
        KeyEntry(
            algorithm=RSA_ALGORITHM,
            key_id=key_id,
            public_key=_b64(der),
            private_key="plaintext-key",  # type: ignore[arg-type]
        )


@pytest.mark.parametrize(
    "overrides",
    [
        {"schema_version": 2},
        {"schema_version": True},
        {"rsa": _key_entry(ED25519_ALGORITHM, b"wrong-key-type")},
        {"ed25519": _key_entry(RSA_ALGORITHM, b"wrong-key-type")},
        {"identity": {"username": "alice"}},
        {"kdf": {"salt": "not-valid"}},
    ],
)
def test_keystore_rejects_inconsistent_components(overrides: dict[str, object]) -> None:
    with pytest.raises(KeystoreValidationError):
        _keystore(**overrides)


def test_strict_json_rejects_missing_extra_duplicate_and_invalid_fields() -> None:
    keystore = _keystore()
    data = keystore.to_dict()

    missing = dict(data)
    del missing["kdf"]
    with pytest.raises(KeystoreValidationError, match="missing fields"):
        Keystore.from_dict(missing)

    extra = dict(data, unknown="value")
    with pytest.raises(KeystoreValidationError, match="unexpected fields"):
        Keystore.from_dict(extra)

    keys = dict(data["keys"])
    del keys["ed25519"]
    with pytest.raises(KeystoreValidationError, match="missing fields"):
        Keystore.from_dict(dict(data, keys=keys))

    raw = keystore.to_json()
    duplicate = raw[:-1] + ',"schema_version":1}'
    with pytest.raises(KeystoreValidationError, match="duplicate JSON field"):
        Keystore.from_json(duplicate)

    with pytest.raises(KeystoreValidationError):
        Keystore.from_json("[]")
    with pytest.raises(KeystoreValidationError):
        Keystore.from_json("not-json")
    with pytest.raises(KeystoreValidationError):
        Keystore.from_json(b"\xff")
    with pytest.raises(KeystoreValidationError):
        Keystore.from_dict({"schema_version": 1, "identity": [], "kdf": {}, "keys": {}})

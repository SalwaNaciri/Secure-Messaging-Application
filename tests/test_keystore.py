"""Tests for the keystore data model (Issue #7)."""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import replace
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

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
    KeystoreUnlockError,
    KeystoreValidationError,
    default_keystore_path,
    derive_encryption_key,
    generate_keystore,
    load_keystore,
    new_kdf_parameters,
    save_keystore,
    unlock_keystore,
)

PASSPHRASE = "correct horse battery staple"
FAST_KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1}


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


def _b64_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


@pytest.fixture(scope="module")
def generated_keystore() -> Keystore:
    return generate_keystore(
        "alice",
        PASSPHRASE,
        created_at=1765929600,
        **FAST_KDF,
    )


def test_generate_and_unlock_round_trip(generated_keystore: Keystore) -> None:
    keystore = generated_keystore
    assert keystore.schema_version == KEYSTORE_SCHEMA_VERSION
    assert keystore.kdf.algorithm == "argon2id"
    assert len(_b64_decode(keystore.kdf.salt)) == SALT_SIZE
    assert len(_b64_decode(keystore.rsa.private_key.nonce)) == NONCE_SIZE
    assert len(_b64_decode(keystore.rsa.private_key.tag)) == TAG_SIZE

    unlocked = unlock_keystore(keystore, PASSPHRASE)
    assert isinstance(unlocked.rsa_private_key, rsa.RSAPrivateKey)
    assert unlocked.rsa_private_key.key_size == 3072
    assert isinstance(unlocked.ed25519_private_key, ed25519.Ed25519PrivateKey)

    rsa_public_der = unlocked.rsa_private_key.public_key().public_bytes(
        Encoding.DER, PublicFormat.SubjectPublicKeyInfo
    )
    ed_public_der = unlocked.ed25519_private_key.public_key().public_bytes(
        Encoding.DER, PublicFormat.SubjectPublicKeyInfo
    )
    assert _b64(rsa_public_der) == keystore.rsa.public_key
    assert _b64(ed_public_der) == keystore.ed25519.public_key

    message = b"round-trip test"
    signature = unlocked.ed25519_private_key.sign(message)
    unlocked.ed25519_private_key.public_key().verify(signature, message)


def test_wrong_passphrase_rejected(generated_keystore: Keystore) -> None:
    wrong = "wrong passphrase value"
    with pytest.raises(KeystoreUnlockError) as exc:
        unlock_keystore(generated_keystore, wrong)
    assert wrong not in str(exc.value)
    assert PASSPHRASE not in str(exc.value)


def test_empty_passphrase_rejected() -> None:
    with pytest.raises(KeystoreValidationError):
        generate_keystore("alice", "", **FAST_KDF)
    with pytest.raises(KeystoreValidationError):
        unlock_keystore(_keystore(), "")


def test_derived_key_is_deterministic_and_salt_dependent() -> None:
    kdf1 = new_kdf_parameters(**FAST_KDF)
    kdf2 = new_kdf_parameters(**FAST_KDF)
    assert kdf1.salt != kdf2.salt
    key1 = derive_encryption_key(PASSPHRASE, kdf1)
    assert len(key1) == DERIVED_KEY_SIZE
    assert key1 == derive_encryption_key(PASSPHRASE, kdf1)
    assert key1 != derive_encryption_key("different passphrase", kdf1)
    assert key1 != derive_encryption_key(PASSPHRASE, kdf2)


def test_fresh_salt_and_nonce_per_generation(generated_keystore: Keystore) -> None:
    other = generate_keystore(
        "alice",
        PASSPHRASE,
        created_at=1765929600,
        **FAST_KDF,
    )
    assert generated_keystore.kdf.salt != other.kdf.salt
    nonces = {
        generated_keystore.rsa.private_key.nonce,
        generated_keystore.ed25519.private_key.nonce,
        other.rsa.private_key.nonce,
        other.ed25519.private_key.nonce,
    }
    assert len(nonces) == 4
    assert generated_keystore.rsa.private_key.ciphertext != other.rsa.private_key.ciphertext
    assert generated_keystore.ed25519.private_key.ciphertext != other.ed25519.private_key.ciphertext


def test_tampered_ciphertext_nonce_and_tag_rejected(generated_keystore: Keystore) -> None:
    rsa_record = generated_keystore.rsa.private_key
    ed_record = generated_keystore.ed25519.private_key

    tampered_ciphertext = bytearray(_b64_decode(rsa_record.ciphertext))
    tampered_ciphertext[0] ^= 0x01
    cases = [
        replace(
            generated_keystore,
            rsa=replace(
                generated_keystore.rsa,
                private_key=replace(
                    rsa_record,
                    ciphertext=_b64(bytes(tampered_ciphertext)),
                ),
            ),
        ),
        replace(
            generated_keystore,
            rsa=replace(
                generated_keystore.rsa,
                private_key=replace(
                    rsa_record,
                    nonce=_b64(bytes([0xAA]) * NONCE_SIZE),
                ),
            ),
        ),
        replace(
            generated_keystore,
            ed25519=replace(
                generated_keystore.ed25519,
                private_key=replace(
                    ed_record,
                    tag=_b64(bytes([0xBB]) * TAG_SIZE),
                ),
            ),
        ),
    ]
    for tampered in cases:
        with pytest.raises(KeystoreUnlockError):
            unlock_keystore(tampered, PASSPHRASE)


def test_tampered_kdf_fields_rejected(generated_keystore: Keystore) -> None:
    tampered_salt = replace(
        generated_keystore.kdf,
        salt=_b64(bytes([0x99]) * SALT_SIZE),
    )
    tampered_time_cost = replace(generated_keystore.kdf, time_cost=2)
    tampered_memory = replace(
        generated_keystore.kdf,
        memory_cost_kib=DEFAULT_ARGON2_MEMORY_COST_KIB + 1,
    )
    for kdf in (tampered_salt, tampered_time_cost, tampered_memory):
        with pytest.raises(KeystoreUnlockError):
            unlock_keystore(replace(generated_keystore, kdf=kdf), PASSPHRASE)

    with pytest.raises(KeystoreValidationError):
        replace(generated_keystore.kdf, parallelism=0)
    with pytest.raises(KeystoreValidationError):
        replace(generated_keystore.kdf, memory_cost_kib=1)


def test_tampered_key_entry_and_identity_fields_rejected(
    generated_keystore: Keystore,
) -> None:
    new_public_der = b"attacker-replaced-public-key-der"
    new_public_b64 = _b64(new_public_der)
    new_key_id = hashlib.sha256(new_public_der).hexdigest()
    replaced_key = replace(
        generated_keystore.rsa,
        key_id=new_key_id,
        public_key=new_public_b64,
    )
    with pytest.raises(KeystoreUnlockError):
        unlock_keystore(replace(generated_keystore, rsa=replaced_key), PASSPHRASE)

    with pytest.raises(KeystoreValidationError):
        replace(generated_keystore.rsa, key_id="0" * 64)
    with pytest.raises(KeystoreValidationError):
        replace(generated_keystore, rsa=generated_keystore.ed25519)
    with pytest.raises(KeystoreValidationError):
        replace(generated_keystore.rsa, public_key=_b64(b"changed-without-key-id"))

    changed_identity = replace(generated_keystore.identity, username="mallory")
    with pytest.raises(KeystoreUnlockError):
        unlock_keystore(
            replace(generated_keystore, identity=changed_identity),
            PASSPHRASE,
        )


def test_save_and_load_keystore_round_trip(
    generated_keystore: Keystore,
    tmp_path: Path,
) -> None:
    path = tmp_path / "nested" / "keystore.json"
    saved = save_keystore(path, generated_keystore)
    assert saved == path
    assert path.exists()
    loaded = load_keystore(path)
    assert loaded == generated_keystore
    assert unlock_keystore(loaded, PASSPHRASE).rsa_private_key.key_size == 3072
    raw = path.read_text(encoding="utf-8")
    assert PASSPHRASE not in raw
    assert "BEGIN PRIVATE KEY" not in raw
    assert "private_key_plaintext" not in raw

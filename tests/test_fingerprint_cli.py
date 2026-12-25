"""Tests for the local fingerprint CLI and TOFU confirmation flows (Issue #14)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from securechat.cli import EXIT_ERROR, EXIT_OK, main
from securechat.fingerprints import PeerPublicKeys
from securechat.keystore import generate_keystore, save_keystore
from securechat.tofu import TofuStore

FAST_KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1}


@pytest.fixture(scope="module")
def rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


@pytest.fixture(scope="module")
def other_rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


@pytest.fixture(scope="module")
def ed_key() -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.generate()


@pytest.fixture(scope="module")
def other_ed_key() -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.generate()


def _peer_keys(
    username: str,
    rsa_key: rsa.RSAPrivateKey,
    ed_key: ed25519.Ed25519PrivateKey,
) -> PeerPublicKeys:
    return PeerPublicKeys.from_public_keys(
        username,
        rsa_public_key=rsa_key.public_key(),
        ed25519_public_key=ed_key.public_key(),
    )


def _write_keys(path: Path, keys: PeerPublicKeys) -> Path:
    path.write_text(json.dumps(keys.to_dict()), encoding="utf-8")
    return path


def _pin(store_path: Path, keys: PeerPublicKeys) -> None:
    store = TofuStore()
    store.check(keys)
    store.save(store_path)


def _formatted(fingerprint: str) -> str:
    return " ".join(fingerprint[index : index + 4] for index in range(0, len(fingerprint), 4))


def test_own_fingerprint_is_stable(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    passphrase = "correct horse battery staple"
    keystore = generate_keystore("alice", passphrase, **FAST_KDF)
    path = tmp_path / "keystore.json"
    save_keystore(path, keystore)
    monkeypatch.setattr("securechat.cli.getpass.getpass", lambda prompt="": passphrase)

    expected = _formatted(PeerPublicKeys.from_keystore(keystore).fingerprint())
    assert main(["fingerprint", "--keystore", str(path)]) == EXIT_OK
    first = capsys.readouterr()
    assert f"fingerprint: {expected}" in first.out
    assert passphrase not in first.out + first.err

    assert main(["fingerprint", "--keystore", str(path)]) == EXIT_OK
    second = capsys.readouterr()
    assert second.out == first.out


def test_changed_rsa_key_is_detected(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    rsa_key: rsa.RSAPrivateKey,
    other_rsa_key: rsa.RSAPrivateKey,
    ed_key: ed25519.Ed25519PrivateKey,
) -> None:
    store_path = tmp_path / "tofu.json"
    monkeypatch.setattr("securechat.cli.default_tofu_path", lambda: store_path)
    original = _peer_keys("bob", rsa_key, ed_key)
    _pin(store_path, original)
    keys_file = _write_keys(tmp_path / "bob.json", _peer_keys("bob", other_rsa_key, ed_key))

    assert main(["fingerprint", "bob", "--public-keys", str(keys_file)]) == EXIT_ERROR
    captured = capsys.readouterr()
    assert "fingerprint changed, refusing to continue until verified" in captured.err
    pinned = TofuStore.load(store_path).get("bob")
    assert pinned is not None
    assert pinned.fingerprint == original.fingerprint()


def test_changed_ed25519_key_is_detected(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    rsa_key: rsa.RSAPrivateKey,
    ed_key: ed25519.Ed25519PrivateKey,
    other_ed_key: ed25519.Ed25519PrivateKey,
) -> None:
    store_path = tmp_path / "tofu.json"
    monkeypatch.setattr("securechat.cli.default_tofu_path", lambda: store_path)
    original = _peer_keys("bob", rsa_key, ed_key)
    _pin(store_path, original)
    keys_file = _write_keys(tmp_path / "bob.json", _peer_keys("bob", rsa_key, other_ed_key))

    assert main(["fingerprint", "bob", "--public-keys", str(keys_file)]) == EXIT_ERROR
    captured = capsys.readouterr()
    assert "fingerprint changed, refusing to continue until verified" in captured.err
    pinned = TofuStore.load(store_path).get("bob")
    assert pinned is not None
    assert pinned.fingerprint == original.fingerprint()


def test_first_use_pins_after_confirmation(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    rsa_key: rsa.RSAPrivateKey,
    ed_key: ed25519.Ed25519PrivateKey,
) -> None:
    store_path = tmp_path / "tofu.json"
    monkeypatch.setattr("securechat.cli.default_tofu_path", lambda: store_path)
    keys = _peer_keys("bob", rsa_key, ed_key)
    keys_file = _write_keys(tmp_path / "bob.json", keys)
    prompts: list[str] = []

    def confirm(prompt: str = "") -> str:
        prompts.append(prompt)
        return "yes"

    monkeypatch.setattr("builtins.input", confirm)
    assert main(["fingerprint", "bob", "--public-keys", str(keys_file)]) == EXIT_OK
    captured = capsys.readouterr()
    assert "first use for bob" in captured.out
    assert f"fingerprint: {_formatted(keys.fingerprint())}" in captured.out
    assert "pinned fingerprint for bob" in captured.out
    assert len(prompts) == 1
    pinned = TofuStore.load(store_path).get("bob")
    assert pinned is not None
    assert pinned.fingerprint == keys.fingerprint()

    def unexpected_prompt(prompt: str = "") -> str:
        raise AssertionError("a matching pin must not prompt again")

    monkeypatch.setattr("builtins.input", unexpected_prompt)
    assert main(["fingerprint", "bob", "--public-keys", str(keys_file)]) == EXIT_OK
    assert "matches the pinned fingerprint" in capsys.readouterr().out


def test_mismatch_fails_with_nonzero_exit_code(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    rsa_key: rsa.RSAPrivateKey,
    other_rsa_key: rsa.RSAPrivateKey,
    ed_key: ed25519.Ed25519PrivateKey,
    other_ed_key: ed25519.Ed25519PrivateKey,
) -> None:
    store_path = tmp_path / "tofu.json"
    monkeypatch.setattr("securechat.cli.default_tofu_path", lambda: store_path)
    original = _peer_keys("bob", rsa_key, ed_key)
    _pin(store_path, original)
    keys_file = _write_keys(
        tmp_path / "bob.json",
        _peer_keys("bob", other_rsa_key, other_ed_key),
    )

    code = main(["fingerprint", "bob", "--public-keys", str(keys_file)])
    captured = capsys.readouterr()
    assert code == EXIT_ERROR
    assert code != EXIT_OK
    assert "fingerprint changed, refusing to continue until verified" in captured.err
    assert TofuStore.load(store_path).get("bob") == TofuStore().check(original).record


def test_reset_without_confirmation_does_nothing(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    rsa_key: rsa.RSAPrivateKey,
    ed_key: ed25519.Ed25519PrivateKey,
) -> None:
    store_path = tmp_path / "tofu.json"
    monkeypatch.setattr("securechat.cli.default_tofu_path", lambda: store_path)
    keys = _peer_keys("bob", rsa_key, ed_key)
    _pin(store_path, keys)
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")

    code = main(["fingerprint", "bob", "--reset"])
    captured = capsys.readouterr()
    output = captured.out + captured.err
    assert code == EXIT_ERROR
    assert "warning:" in output
    assert "will be treated as new" in output
    pinned = TofuStore.load(store_path).get("bob")
    assert pinned is not None
    assert pinned.fingerprint == keys.fingerprint()


def test_reset_with_explicit_yes_removes_pin(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    rsa_key: rsa.RSAPrivateKey,
    ed_key: ed25519.Ed25519PrivateKey,
) -> None:
    store_path = tmp_path / "tofu.json"
    monkeypatch.setattr("securechat.cli.default_tofu_path", lambda: store_path)
    keys = _peer_keys("bob", rsa_key, ed_key)
    _pin(store_path, keys)
    monkeypatch.setattr("builtins.input", lambda prompt="": "yes")

    assert main(["fingerprint", "bob", "--reset"]) == EXIT_OK
    assert "reset TOFU pin for bob" in capsys.readouterr().out
    assert TofuStore.load(store_path).get("bob") is None

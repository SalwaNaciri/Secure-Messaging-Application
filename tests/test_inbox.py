"""Tests for verified inbox processing and replay protection at the CLI boundary."""

from __future__ import annotations

import json
import time
from dataclasses import replace
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import Request

import pytest

from securechat.cli import EXIT_ERROR, EXIT_OK, main
from securechat.crypto.signing import sign_envelope
from securechat.fingerprints import PeerPublicKeys
from securechat.key_exchange import load_peer_key_objects, server_key_payload
from securechat.keystore import (
    Keystore,
    UnlockedKeyMaterial,
    generate_keystore,
    save_keystore,
    unlock_keystore,
)
from securechat.protocol.envelope import MessageEnvelope, decode_b64url, encode_b64url
from securechat.sending import build_signed_envelope
from securechat.session import Session, SessionStore
from securechat.tofu import TofuStore

PASSPHRASE = "keystore passphrase"
SERVER = "http://127.0.0.1:8443"
TOKEN = "inbox-session-token"
PLAINTEXT = "secret inbox message CANARY-INBOX"


class FakeResponse:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self._body = body

    def __enter__(self) -> FakeResponse:
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        return None

    def read(self, size: int = -1) -> bytes:
        return self._body if size < 0 else self._body[:size]


class FakeWebSocket:
    def __init__(self, frames: list[dict[str, object]]) -> None:
        self._frames = list(frames)
        self.sent: list[dict[str, object]] = []
        self.closed = False
        self._ready_sent = False

    def __enter__(self) -> FakeWebSocket:
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.closed = True

    def send(self, payload: str) -> None:
        self.sent.append(json.loads(payload))

    def recv(self, timeout: float | None = None) -> str:
        if not self._ready_sent:
            self._ready_sent = True
            return json.dumps({"type": "ready", "username": "bob"})
        if self._frames:
            return json.dumps(self._frames.pop(0))
        raise TimeoutError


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
def mallory_keystore() -> Keystore:
    return generate_keystore(
        "mallory",
        PASSPHRASE,
        time_cost=1,
        memory_cost_kib=8192,
        parallelism=1,
        created_at=1,
    )


@pytest.fixture(scope="module")
def bob_keystore_path(
    tmp_path_factory: pytest.TempPathFactory,
    bob_keystore: Keystore,
) -> Path:
    path = tmp_path_factory.mktemp("inbox-cli") / "bob.json"
    save_keystore(path, bob_keystore)
    return path


@pytest.fixture(scope="module")
def alice_unlocked(alice_keystore: Keystore) -> UnlockedKeyMaterial:
    return unlock_keystore(alice_keystore, PASSPHRASE)


@pytest.fixture(scope="module")
def mallory_unlocked(mallory_keystore: Keystore) -> UnlockedKeyMaterial:
    return unlock_keystore(mallory_keystore, PASSPHRASE)


@pytest.fixture(scope="module")
def alice_peer_keys(alice_keystore: Keystore) -> PeerPublicKeys:
    return PeerPublicKeys.from_keystore(alice_keystore)


@pytest.fixture(scope="module")
def bob_peer_keys(bob_keystore: Keystore) -> PeerPublicKeys:
    return PeerPublicKeys.from_keystore(bob_keystore)


@pytest.fixture(scope="module")
def mallory_peer_keys(mallory_keystore: Keystore) -> PeerPublicKeys:
    return PeerPublicKeys.from_keystore(mallory_keystore)


@pytest.fixture(scope="module")
def alice_key_response(alice_keystore: Keystore) -> dict[str, object]:
    return {
        "username": "alice",
        **server_key_payload(alice_keystore),
        "updated_at": 123,
    }


def _setup_paths(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> tuple[Path, Path, Path]:
    session_path = tmp_path / "sessions.json"
    tofu_path = tmp_path / "tofu.json"
    replay_path = tmp_path / "replay.json"
    monkeypatch.setattr("securechat.cli.default_session_path", lambda: session_path)
    monkeypatch.setattr("securechat.cli.default_tofu_path", lambda: tofu_path)
    monkeypatch.setattr("securechat.cli.default_replay_path", lambda: replay_path)
    return session_path, tofu_path, replay_path


def _write_bob_session(session_path: Path) -> None:
    SessionStore(
        [
            Session(
                server=SERVER,
                username="bob",
                token=TOKEN,
                expires_at=int(time.time()) + 3600,
            )
        ]
    ).save(session_path)


def _pin_alice(tofu_path: Path, alice_peer_keys: PeerPublicKeys) -> None:
    store = TofuStore()
    store.repin(alice_peer_keys)
    store.save(tofu_path)


def _install_key_server(
    monkeypatch: pytest.MonkeyPatch,
    response: dict[str, object],
) -> list[Request]:
    requests: list[Request] = []

    def fake_urlopen(request: Request, timeout: float) -> FakeResponse:
        requests.append(request)
        assert urlparse(request.full_url).path == "/keys/alice"
        return FakeResponse(200, json.dumps(response).encode("utf-8"))

    monkeypatch.setattr("securechat.client.urlopen", fake_urlopen)
    return requests


def _install_ws_sequence(
    monkeypatch: pytest.MonkeyPatch,
    *batches: list[dict[str, object]],
) -> list[FakeWebSocket]:
    connections: list[FakeWebSocket] = []

    def fake_connect(uri: str, **kwargs: object) -> FakeWebSocket:
        index = len(connections)
        if index >= len(batches):
            raise AssertionError("unexpected websocket connection")
        connection = FakeWebSocket(batches[index])
        connections.append(connection)
        return connection

    monkeypatch.setattr("securechat.client.ws_connect", fake_connect)
    return connections


def _set_passphrases(
    monkeypatch: pytest.MonkeyPatch,
    *values: str,
) -> list[str]:
    iterator = iter(values)
    prompts: list[str] = []

    def fake_getpass(prompt: str = "") -> str:
        prompts.append(prompt)
        try:
            return next(iterator)
        except StopIteration:
            raise AssertionError(f"unexpected password prompt: {prompt}") from None

    monkeypatch.setattr("securechat.cli.getpass.getpass", fake_getpass)
    return prompts


def _prepare_inbox(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    alice_peer_keys: PeerPublicKeys,
    alice_key_response: dict[str, object],
    *,
    pin_alice: bool = True,
) -> tuple[Path, Path, Path]:
    session_path, tofu_path, replay_path = _setup_paths(monkeypatch, tmp_path)
    _write_bob_session(session_path)
    if pin_alice:
        _pin_alice(tofu_path, alice_peer_keys)
    _install_key_server(monkeypatch, alice_key_response)
    return session_path, tofu_path, replay_path


def _message_frame(envelope: MessageEnvelope) -> dict[str, object]:
    return {
        "type": "message",
        "server_id": "server-id-1",
        "from": envelope.sender_id,
        "received_at": int(time.time()),
        "envelope": envelope.to_dict(),
    }


def _inbox_args(bob_keystore_path: Path) -> list[str]:
    return [
        "inbox",
        "--keystore",
        str(bob_keystore_path),
        "--server",
        SERVER,
        "--once",
    ]


def _alice_envelope(
    alice_keystore: Keystore,
    alice_unlocked: UnlockedKeyMaterial,
    bob_peer_keys: PeerPublicKeys,
    *,
    plaintext: str = PLAINTEXT,
    counter: int = 0,
    timestamp: int | None = None,
) -> MessageEnvelope:
    return build_signed_envelope(
        keystore=alice_keystore,
        unlocked=alice_unlocked,
        peer_keys=bob_peer_keys,
        plaintext=plaintext,
        counter=counter,
        timestamp=timestamp,
    )


def test_inbox_accepts_gap_after_lost_counter(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    alice_keystore: Keystore,
    alice_unlocked: UnlockedKeyMaterial,
    bob_keystore_path: Path,
    bob_peer_keys: PeerPublicKeys,
    alice_peer_keys: PeerPublicKeys,
    alice_key_response: dict[str, object],
) -> None:
    _, _, replay_path = _prepare_inbox(
        monkeypatch,
        tmp_path,
        alice_peer_keys,
        alice_key_response,
    )
    replay_path.write_text(
        json.dumps(
            {
                "version": 1,
                "last_counter": {"alice": 4},
                "seen_message_ids": [],
            }
        ),
        encoding="utf-8",
    )
    envelope = _alice_envelope(
        alice_keystore,
        alice_unlocked,
        bob_peer_keys,
        counter=6,
    )
    _set_passphrases(monkeypatch, PASSPHRASE)
    _install_ws_sequence(monkeypatch, [_message_frame(envelope)])

    code = main(_inbox_args(bob_keystore_path))
    captured = capsys.readouterr()
    assert code == EXIT_OK
    assert f"alice: {PLAINTEXT}" in captured.out
    assert captured.err == ""
    saved = json.loads(replay_path.read_text(encoding="utf-8"))
    assert saved["last_counter"] == {"alice": 6}


@pytest.mark.parametrize("counter", [5, 4], ids=["equal", "lower"])
def test_inbox_rejects_lower_or_equal_counter_as_replay(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    alice_keystore: Keystore,
    alice_unlocked: UnlockedKeyMaterial,
    bob_keystore_path: Path,
    bob_peer_keys: PeerPublicKeys,
    alice_peer_keys: PeerPublicKeys,
    alice_key_response: dict[str, object],
    counter: int,
) -> None:
    _, _, replay_path = _prepare_inbox(
        monkeypatch,
        tmp_path,
        alice_peer_keys,
        alice_key_response,
    )
    initial_state = {
        "version": 1,
        "last_counter": {"alice": 5},
        "seen_message_ids": [],
    }
    replay_path.write_text(json.dumps(initial_state), encoding="utf-8")
    envelope = _alice_envelope(
        alice_keystore,
        alice_unlocked,
        bob_peer_keys,
        counter=counter,
    )
    _set_passphrases(monkeypatch, PASSPHRASE)
    _install_ws_sequence(monkeypatch, [_message_frame(envelope)])

    code = main(_inbox_args(bob_keystore_path))
    captured = capsys.readouterr()
    assert code == EXIT_OK
    assert "rejected message: replay" in captured.err
    assert PLAINTEXT not in captured.out + captured.err
    assert json.loads(replay_path.read_text(encoding="utf-8")) == initial_state


def test_inbox_tampered_ciphertext_rejected_without_replay_state_update(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    alice_keystore: Keystore,
    alice_unlocked: UnlockedKeyMaterial,
    bob_keystore_path: Path,
    bob_peer_keys: PeerPublicKeys,
    alice_peer_keys: PeerPublicKeys,
    alice_key_response: dict[str, object],
) -> None:
    _, _, replay_path = _prepare_inbox(
        monkeypatch,
        tmp_path,
        alice_peer_keys,
        alice_key_response,
    )
    envelope = _alice_envelope(alice_keystore, alice_unlocked, bob_peer_keys)
    tampered_data = envelope.to_dict()
    ciphertext = bytearray(decode_b64url(str(tampered_data["ciphertext"])))
    ciphertext[0] ^= 0x01
    tampered_data["ciphertext"] = encode_b64url(bytes(ciphertext))
    tampered = MessageEnvelope.from_dict(tampered_data)
    _set_passphrases(monkeypatch, PASSPHRASE, PASSPHRASE)
    _install_ws_sequence(
        monkeypatch,
        [_message_frame(tampered)],
        [_message_frame(envelope)],
    )

    assert main(_inbox_args(bob_keystore_path)) == EXIT_OK
    first = capsys.readouterr()
    assert "rejected message: bad-signature" in first.err
    assert PLAINTEXT not in first.out + first.err
    assert not replay_path.exists()

    assert main(_inbox_args(bob_keystore_path)) == EXIT_OK
    second = capsys.readouterr()
    assert f"alice: {PLAINTEXT}" in second.out
    assert second.err == ""
    saved = json.loads(replay_path.read_text(encoding="utf-8"))
    assert saved["last_counter"] == {"alice": 0}


def test_inbox_rejects_message_signed_by_different_key(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    alice_keystore: Keystore,
    alice_unlocked: UnlockedKeyMaterial,
    mallory_keystore: Keystore,
    mallory_unlocked: UnlockedKeyMaterial,
    bob_keystore_path: Path,
    bob_peer_keys: PeerPublicKeys,
    alice_peer_keys: PeerPublicKeys,
    alice_key_response: dict[str, object],
) -> None:
    _, _, replay_path = _prepare_inbox(
        monkeypatch,
        tmp_path,
        alice_peer_keys,
        alice_key_response,
    )
    envelope = _alice_envelope(alice_keystore, alice_unlocked, bob_peer_keys)
    unsigned = replace(
        envelope,
        signature=encode_b64url(b"\x00" * 64),
        sender_key_id=mallory_keystore.ed25519.key_id,
    )
    forged = sign_envelope(unsigned, mallory_unlocked.ed25519_private_key)
    _set_passphrases(monkeypatch, PASSPHRASE)
    _install_ws_sequence(monkeypatch, [_message_frame(forged)])

    code = main(_inbox_args(bob_keystore_path))
    captured = capsys.readouterr()
    assert code == EXIT_OK
    assert "rejected message: bad-signature" in captured.err
    assert PLAINTEXT not in captured.out + captured.err
    assert not replay_path.exists()


def test_inbox_rejects_message_for_another_recipient(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    alice_keystore: Keystore,
    alice_unlocked: UnlockedKeyMaterial,
    bob_keystore_path: Path,
    mallory_peer_keys: PeerPublicKeys,
    alice_peer_keys: PeerPublicKeys,
    alice_key_response: dict[str, object],
) -> None:
    _, _, replay_path = _prepare_inbox(
        monkeypatch,
        tmp_path,
        alice_peer_keys,
        alice_key_response,
    )
    mallory_rsa_public, mallory_ed_public = load_peer_key_objects(mallory_peer_keys)
    carol_peer_keys = PeerPublicKeys.from_public_keys(
        "carol",
        rsa_public_key=mallory_rsa_public,
        ed25519_public_key=mallory_ed_public,
    )
    envelope = build_signed_envelope(
        keystore=alice_keystore,
        unlocked=alice_unlocked,
        peer_keys=carol_peer_keys,
        plaintext=PLAINTEXT,
        counter=0,
    )
    _set_passphrases(monkeypatch, PASSPHRASE)
    _install_ws_sequence(monkeypatch, [_message_frame(envelope)])

    code = main(_inbox_args(bob_keystore_path))
    captured = capsys.readouterr()
    assert code == EXIT_OK
    assert "rejected message: wrong-recipient" in captured.err
    assert PLAINTEXT not in captured.out + captured.err
    assert not replay_path.exists()


def test_inbox_restart_still_rejects_old_message(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    alice_keystore: Keystore,
    alice_unlocked: UnlockedKeyMaterial,
    bob_keystore_path: Path,
    bob_peer_keys: PeerPublicKeys,
    alice_peer_keys: PeerPublicKeys,
    alice_key_response: dict[str, object],
) -> None:
    _, _, replay_path = _prepare_inbox(
        monkeypatch,
        tmp_path,
        alice_peer_keys,
        alice_key_response,
    )
    envelope = _alice_envelope(alice_keystore, alice_unlocked, bob_peer_keys)
    _set_passphrases(monkeypatch, PASSPHRASE, PASSPHRASE)
    _install_ws_sequence(
        monkeypatch,
        [_message_frame(envelope)],
        [_message_frame(envelope)],
    )

    assert main(_inbox_args(bob_keystore_path)) == EXIT_OK
    first = capsys.readouterr()
    assert f"alice: {PLAINTEXT}" in first.out
    assert replay_path.exists()

    assert main(_inbox_args(bob_keystore_path)) == EXIT_OK
    second = capsys.readouterr()
    assert "rejected message: replay" in second.err
    assert PLAINTEXT not in second.out + second.err


def test_inbox_rejects_stale_timestamp(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    alice_keystore: Keystore,
    alice_unlocked: UnlockedKeyMaterial,
    bob_keystore_path: Path,
    bob_peer_keys: PeerPublicKeys,
    alice_peer_keys: PeerPublicKeys,
    alice_key_response: dict[str, object],
) -> None:
    _, _, replay_path = _prepare_inbox(
        monkeypatch,
        tmp_path,
        alice_peer_keys,
        alice_key_response,
    )
    stale_timestamp = time.time_ns() // 1_000_000 - 10_000_000
    envelope = _alice_envelope(
        alice_keystore,
        alice_unlocked,
        bob_peer_keys,
        timestamp=stale_timestamp,
    )
    _set_passphrases(monkeypatch, PASSPHRASE)
    _install_ws_sequence(monkeypatch, [_message_frame(envelope)])

    code = main(_inbox_args(bob_keystore_path))
    captured = capsys.readouterr()
    assert code == EXIT_OK
    assert "rejected message: stale" in captured.err
    assert PLAINTEXT not in captured.out + captured.err
    assert not replay_path.exists()


def test_inbox_rejects_unpinned_sender_as_unknown_key(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    alice_keystore: Keystore,
    alice_unlocked: UnlockedKeyMaterial,
    bob_keystore_path: Path,
    bob_peer_keys: PeerPublicKeys,
    alice_peer_keys: PeerPublicKeys,
    alice_key_response: dict[str, object],
) -> None:
    _prepare_inbox(
        monkeypatch,
        tmp_path,
        alice_peer_keys,
        alice_key_response,
        pin_alice=False,
    )
    envelope = _alice_envelope(alice_keystore, alice_unlocked, bob_peer_keys)

    def fail_urlopen(request: Request, timeout: float) -> FakeResponse:
        raise AssertionError("key lookup must not happen for an unpinned sender")

    monkeypatch.setattr("securechat.client.urlopen", fail_urlopen)
    _set_passphrases(monkeypatch, PASSPHRASE)
    _install_ws_sequence(monkeypatch, [_message_frame(envelope)])

    code = main(_inbox_args(bob_keystore_path))
    captured = capsys.readouterr()
    assert code == EXIT_OK
    assert "rejected message: unknown-key" in captured.err
    assert PLAINTEXT not in captured.out + captured.err


def test_inbox_rejects_corrupt_replay_state_before_connecting(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    bob_keystore_path: Path,
    alice_peer_keys: PeerPublicKeys,
    alice_key_response: dict[str, object],
) -> None:
    _, _, replay_path = _prepare_inbox(
        monkeypatch,
        tmp_path,
        alice_peer_keys,
        alice_key_response,
    )
    replay_path.write_text("not json", encoding="utf-8")

    def fail_getpass(prompt: str = "") -> str:
        raise AssertionError("passphrase prompt must not be shown")

    def fail_connect(uri: str, **kwargs: object) -> FakeWebSocket:
        raise AssertionError("websocket must not be opened")

    monkeypatch.setattr("securechat.cli.getpass.getpass", fail_getpass)
    monkeypatch.setattr("securechat.client.ws_connect", fail_connect)
    code = main(_inbox_args(bob_keystore_path))
    captured = capsys.readouterr()
    assert code == EXIT_ERROR
    assert "could not load replay state" in captured.err
    assert PLAINTEXT not in captured.out + captured.err


def test_inbox_requires_valid_session(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    bob_keystore_path: Path,
    alice_peer_keys: PeerPublicKeys,
    alice_key_response: dict[str, object],
) -> None:
    session_path, _, _ = _prepare_inbox(
        monkeypatch,
        tmp_path,
        alice_peer_keys,
        alice_key_response,
    )
    SessionStore(
        [
            Session(
                server=SERVER,
                username="bob",
                token=TOKEN,
                expires_at=1,
            )
        ]
    ).save(session_path)

    def fail_connect(uri: str, **kwargs: object) -> FakeWebSocket:
        raise AssertionError("websocket must not be opened")

    monkeypatch.setattr("securechat.client.ws_connect", fail_connect)
    code = main(_inbox_args(bob_keystore_path))
    captured = capsys.readouterr()
    assert code == EXIT_ERROR
    assert "not logged in as bob" in captured.err
    assert PLAINTEXT not in captured.out + captured.err

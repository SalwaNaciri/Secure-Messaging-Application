"""Tests for the encrypted send CLI flow."""

from __future__ import annotations

import json
import time
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import Request

import pytest

from securechat.cli import EXIT_ERROR, EXIT_OK, main
from securechat.counters import CounterStore
from securechat.crypto.hybrid import decrypt_message
from securechat.crypto.signing import verify_envelope
from securechat.fingerprints import PeerPublicKeys
from securechat.key_exchange import load_peer_key_objects, server_key_payload
from securechat.keystore import (
    Keystore,
    UnlockedKeyMaterial,
    generate_keystore,
    save_keystore,
    unlock_keystore,
)
from securechat.protocol.envelope import MessageEnvelope
from securechat.session import Session, SessionStore
from securechat.tofu import TofuStore

PASSPHRASE = "keystore passphrase"
SERVER = "http://127.0.0.1:8443"
TOKEN = "secret-session-token"
PLAINTEXT = "secret message for bob"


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
    def __init__(self, *, error_code: str | None = None) -> None:
        self.error_code = error_code
        self.sent: list[dict[str, object]] = []
        self._ready_sent = False
        self._ack_sent = False
        self.closed = False

    def __enter__(self) -> FakeWebSocket:
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.closed = True

    def send(self, payload: str) -> None:
        self.sent.append(json.loads(payload))

    def recv(self, timeout: float | None = None) -> str:
        if not self._ready_sent:
            self._ready_sent = True
            return json.dumps({"type": "ready", "username": "alice"})
        if self.error_code is not None:
            return json.dumps({"type": "error", "code": self.error_code})
        if not self._ack_sent:
            self._ack_sent = True
            message_id = self.sent[-1].get("id")
            return json.dumps(
                {
                    "type": "ack",
                    "id": message_id,
                    "status": "delivered",
                    "server_id": "server-id-1",
                }
            )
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
def alice_keystore_path(
    tmp_path_factory: pytest.TempPathFactory,
    alice_keystore: Keystore,
) -> Path:
    path = tmp_path_factory.mktemp("send-cli") / "alice.json"
    save_keystore(path, alice_keystore)
    return path


@pytest.fixture(scope="module")
def alice_unlocked(alice_keystore: Keystore) -> UnlockedKeyMaterial:
    return unlock_keystore(alice_keystore, PASSPHRASE)


@pytest.fixture(scope="module")
def bob_unlocked(bob_keystore: Keystore) -> UnlockedKeyMaterial:
    return unlock_keystore(bob_keystore, PASSPHRASE)


@pytest.fixture(scope="module")
def bob_peer_keys(bob_keystore: Keystore) -> PeerPublicKeys:
    return PeerPublicKeys.from_keystore(bob_keystore)


@pytest.fixture(scope="module")
def bob_key_response(bob_keystore: Keystore) -> dict[str, object]:
    return {
        "username": "bob",
        **server_key_payload(bob_keystore),
        "updated_at": 123,
    }


def _setup_paths(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> tuple[Path, Path, Path]:
    session_path = tmp_path / "sessions.json"
    tofu_path = tmp_path / "tofu.json"
    counter_path = tmp_path / "counters.json"
    monkeypatch.setattr("securechat.cli.default_session_path", lambda: session_path)
    monkeypatch.setattr("securechat.cli.default_tofu_path", lambda: tofu_path)
    monkeypatch.setattr("securechat.cli.default_counter_path", lambda: counter_path)
    return session_path, tofu_path, counter_path


def _write_session(session_path: Path, *, expires_at: int | None = None) -> None:
    expiry = int(time.time()) + 3600 if expires_at is None else expires_at
    store = SessionStore(
        [
            Session(
                server=SERVER,
                username="alice",
                token=TOKEN,
                expires_at=expiry,
            )
        ]
    )
    store.save(session_path)


def _pin(
    tofu_path: Path,
    peer_keys: PeerPublicKeys,
) -> None:
    store = TofuStore()
    store.repin(peer_keys)
    store.save(tofu_path)


def _install_key_server(
    monkeypatch: pytest.MonkeyPatch,
    response: dict[str, object],
) -> list[Request]:
    requests: list[Request] = []

    def fake_urlopen(request: Request, timeout: float) -> FakeResponse:
        requests.append(request)
        assert urlparse(request.full_url).path == "/keys/bob"
        body = json.dumps(response).encode("utf-8")
        return FakeResponse(200, body)

    monkeypatch.setattr("securechat.client.urlopen", fake_urlopen)
    return requests


def _install_ws_sequence(
    monkeypatch: pytest.MonkeyPatch,
    error_codes: list[str | None],
) -> list[FakeWebSocket]:
    connections: list[FakeWebSocket] = []

    def fake_connect(uri: str, **kwargs: object) -> FakeWebSocket:
        index = len(connections)
        if index >= len(error_codes):
            raise AssertionError("unexpected websocket connection")
        connection = FakeWebSocket(error_code=error_codes[index])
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


def _sent_frames(connection: FakeWebSocket) -> list[dict[str, object]]:
    return [frame for frame in connection.sent if frame.get("type") == "send"]


def _sent_envelopes(connection: FakeWebSocket) -> list[MessageEnvelope]:
    return [
        MessageEnvelope.from_dict(frame["envelope"])  # type: ignore[arg-type]
        for frame in _sent_frames(connection)
    ]


def test_send_encrypts_signs_and_persists_counter(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    alice_keystore: Keystore,
    alice_keystore_path: Path,
    bob_unlocked: UnlockedKeyMaterial,
    bob_peer_keys: PeerPublicKeys,
    bob_key_response: dict[str, object],
) -> None:
    session_path, tofu_path, counter_path = _setup_paths(monkeypatch, tmp_path)
    _write_session(session_path)
    _pin(tofu_path, bob_peer_keys)
    prompts = _set_passphrases(monkeypatch, PASSPHRASE)
    _install_key_server(monkeypatch, bob_key_response)
    connections = _install_ws_sequence(monkeypatch, [None])

    code = main(
        [
            "send",
            "bob",
            PLAINTEXT,
            "--keystore",
            str(alice_keystore_path),
            "--server",
            SERVER,
        ]
    )
    captured = capsys.readouterr()
    assert code == EXIT_OK
    assert prompts == ["Keystore passphrase: "]
    assert len(connections) == 1
    assert connections[0].sent[0] == {"type": "auth", "token": TOKEN}
    envelopes = _sent_envelopes(connections[0])
    assert len(envelopes) == 1
    envelope = envelopes[0]
    assert envelope.sender_id == "alice"
    assert envelope.recipient_id == "bob"
    assert envelope.counter == 0
    assert envelope.sender_key_id == alice_keystore.ed25519.key_id
    assert envelope.recipient_key_id == bob_peer_keys.rsa_key_id
    _, alice_ed_public = load_peer_key_objects(PeerPublicKeys.from_keystore(alice_keystore))
    assert verify_envelope(envelope, alice_ed_public) is True
    plaintext = decrypt_message(
        envelope,
        sender_id="alice",
        recipient_id="bob",
        message_id=envelope.message_id,
        counter=envelope.counter,
        timestamp=envelope.timestamp,
        recipient_private_key=bob_unlocked.rsa_private_key,
    )
    assert plaintext == PLAINTEXT.encode("utf-8")
    assert envelope.message_id in captured.out
    assert "status: delivered" in captured.out
    assert PLAINTEXT not in captured.out + captured.err
    assert TOKEN not in captured.out + captured.err
    assert PASSPHRASE not in captured.out + captured.err
    assert CounterStore.load(counter_path).get(SERVER, "alice", "bob") == 0


def test_send_persists_counter_before_ack_and_never_reuses_after_failure(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    alice_keystore_path: Path,
    bob_peer_keys: PeerPublicKeys,
    bob_key_response: dict[str, object],
) -> None:
    session_path, tofu_path, counter_path = _setup_paths(monkeypatch, tmp_path)
    _write_session(session_path)
    _pin(tofu_path, bob_peer_keys)
    _set_passphrases(monkeypatch, PASSPHRASE, PASSPHRASE)
    _install_key_server(monkeypatch, bob_key_response)
    connections = _install_ws_sequence(monkeypatch, ["recipient_offline", None])
    args = [
        "send",
        "bob",
        PLAINTEXT,
        "--keystore",
        str(alice_keystore_path),
        "--server",
        SERVER,
    ]

    assert main(args) == EXIT_ERROR
    first_output = capsys.readouterr()
    assert "recipient is offline; offline delivery is not supported yet" in first_output.err
    assert PLAINTEXT not in first_output.out + first_output.err
    assert CounterStore.load(counter_path).get(SERVER, "alice", "bob") == 0
    first_envelope = _sent_envelopes(connections[0])[0]
    assert first_envelope.counter == 0

    assert main(args) == EXIT_OK
    capsys.readouterr()
    assert CounterStore.load(counter_path).get(SERVER, "alice", "bob") == 1
    second_envelope = _sent_envelopes(connections[1])[0]
    assert second_envelope.counter == 1
    assert second_envelope.message_id != first_envelope.message_id


def test_send_refuses_unpinned_contact_without_network_or_silent_pin(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    alice_keystore_path: Path,
) -> None:
    session_path, tofu_path, counter_path = _setup_paths(monkeypatch, tmp_path)
    _write_session(session_path)

    def fail_getpass(prompt: str = "") -> str:
        raise AssertionError("passphrase prompt must not be shown")

    def fail_urlopen(request: Request, timeout: float) -> FakeResponse:
        raise AssertionError("network must not be called")

    def fail_connect(uri: str, **kwargs: object) -> FakeWebSocket:
        raise AssertionError("websocket must not be opened")

    monkeypatch.setattr("securechat.cli.getpass.getpass", fail_getpass)
    monkeypatch.setattr("securechat.client.urlopen", fail_urlopen)
    monkeypatch.setattr("securechat.client.ws_connect", fail_connect)
    code = main(
        [
            "send",
            "bob",
            PLAINTEXT,
            "--keystore",
            str(alice_keystore_path),
            "--server",
            SERVER,
        ]
    )
    captured = capsys.readouterr()
    assert code == EXIT_ERROR
    assert (
        "contact 'bob' is not pinned; run 'securechat fingerprint bob' first"
        in captured.err
    )
    assert PLAINTEXT not in captured.out + captured.err
    assert not tofu_path.exists()
    assert not counter_path.exists()


def test_send_refuses_tofu_mismatch_before_unlock_or_send(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    alice_keystore: Keystore,
    alice_keystore_path: Path,
    bob_peer_keys: PeerPublicKeys,
    bob_key_response: dict[str, object],
) -> None:
    session_path, tofu_path, counter_path = _setup_paths(monkeypatch, tmp_path)
    _write_session(session_path)
    alice_rsa_public, alice_ed_public = load_peer_key_objects(
        PeerPublicKeys.from_keystore(alice_keystore)
    )
    wrong_keys = PeerPublicKeys.from_public_keys(
        "bob",
        rsa_public_key=alice_rsa_public,
        ed25519_public_key=alice_ed_public,
    )
    _pin(tofu_path, wrong_keys)
    _install_key_server(monkeypatch, bob_key_response)
    assert wrong_keys != bob_peer_keys

    def fail_getpass(prompt: str = "") -> str:
        raise AssertionError("passphrase prompt must not be shown")

    def fail_connect(uri: str, **kwargs: object) -> FakeWebSocket:
        raise AssertionError("websocket must not be opened")

    monkeypatch.setattr("securechat.cli.getpass.getpass", fail_getpass)
    monkeypatch.setattr("securechat.client.ws_connect", fail_connect)
    code = main(
        [
            "send",
            "bob",
            PLAINTEXT,
            "--keystore",
            str(alice_keystore_path),
            "--server",
            SERVER,
        ]
    )
    captured = capsys.readouterr()
    assert code == EXIT_ERROR
    assert "TOFU key change rejected for bob" in captured.err
    assert PLAINTEXT not in captured.out + captured.err
    assert not counter_path.exists()


def test_send_requires_valid_session(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    alice_keystore_path: Path,
) -> None:
    session_path, _, counter_path = _setup_paths(monkeypatch, tmp_path)
    _write_session(session_path, expires_at=1)

    def fail_urlopen(request: Request, timeout: float) -> FakeResponse:
        raise AssertionError("network must not be called")

    monkeypatch.setattr("securechat.client.urlopen", fail_urlopen)
    code = main(
        [
            "send",
            "bob",
            PLAINTEXT,
            "--keystore",
            str(alice_keystore_path),
            "--server",
            SERVER,
        ]
    )
    captured = capsys.readouterr()
    assert code == EXIT_ERROR
    assert "not logged in as alice" in captured.err
    assert "securechat login --username alice" in captured.err
    assert PLAINTEXT not in captured.out + captured.err
    assert not counter_path.exists()


def test_send_corrupt_counter_store_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    alice_keystore_path: Path,
    bob_peer_keys: PeerPublicKeys,
    bob_key_response: dict[str, object],
) -> None:
    session_path, tofu_path, counter_path = _setup_paths(monkeypatch, tmp_path)
    _write_session(session_path)
    _pin(tofu_path, bob_peer_keys)
    counter_path.write_text("not json", encoding="utf-8")
    _set_passphrases(monkeypatch, PASSPHRASE)
    _install_key_server(monkeypatch, bob_key_response)

    def fail_connect(uri: str, **kwargs: object) -> FakeWebSocket:
        raise AssertionError("websocket must not be opened")

    monkeypatch.setattr("securechat.client.ws_connect", fail_connect)
    code = main(
        [
            "send",
            "bob",
            PLAINTEXT,
            "--keystore",
            str(alice_keystore_path),
            "--server",
            SERVER,
        ]
    )
    captured = capsys.readouterr()
    assert code == EXIT_ERROR
    assert "could not allocate message counter" in captured.err
    assert PLAINTEXT not in captured.out + captured.err
    assert TOKEN not in captured.out + captured.err
    assert counter_path.read_text(encoding="utf-8") == "not json"

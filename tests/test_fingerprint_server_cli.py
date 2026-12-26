"""Tests for server-backed fingerprint lookup and TOFU verification (Refs #14)."""

from __future__ import annotations

import base64
import socket
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.request import urlopen

import pytest
import uvicorn
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from fastapi import FastAPI

from securechat.cli import EXIT_ERROR, EXIT_OK, main
from securechat.client import ApiClient
from securechat.fingerprints import PeerPublicKeys
from securechat.key_exchange import server_key_payload
from securechat.keystore import Keystore, generate_keystore, save_keystore
from securechat.server.app import create_app
from securechat.server.config import Settings
from securechat.server.security import Argon2Params
from securechat.session import Session, SessionStore
from securechat.tofu import TofuStore

PASSPHRASE = "keystore passphrase"
SERVER_PASSWORD = "correct horse battery"
MESSAGE = "server fingerprint e2e secret"
FAST_KDF = {"time_cost": 1, "memory_cost_kib": 8192, "parallelism": 1}
FAST_ARGON2 = Argon2Params(time_cost=1, memory_cost_kib=8, parallelism=1)


@dataclass(frozen=True)
class InProcessServer:
    url: str
    app: FastAPI


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_server(server: uvicorn.Server, server_url: str) -> None:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if server.started:
            try:
                with urlopen(f"{server_url}/health", timeout=0.5) as response:
                    if response.status == 200:
                        return
            except OSError:
                pass
        time.sleep(0.02)
    raise AssertionError("in-process server did not start")


def _stop_server(server: uvicorn.Server, thread: threading.Thread) -> None:
    server.should_exit = True
    thread.join(timeout=10)
    if thread.is_alive():
        server.force_exit = True
        thread.join(timeout=5)


@pytest.fixture
def server(tmp_path: Path):
    port = _free_port()
    url = f"http://127.0.0.1:{port}"
    app = create_app(
        Settings(
            db_path=str(tmp_path / "server.db"),
            argon2=FAST_ARGON2,
        )
    )
    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        log_level="warning",
        access_log=False,
        log_config=None,
    )
    uvicorn_server = uvicorn.Server(config)
    thread = threading.Thread(
        target=uvicorn_server.run,
        name="fingerprint-test-server",
        daemon=True,
    )
    thread.start()
    try:
        _wait_for_server(uvicorn_server, url)
        yield InProcessServer(url=url, app=app)
    finally:
        if thread.is_alive():
            _stop_server(uvicorn_server, thread)


@pytest.fixture(scope="module")
def bob_keystore() -> Keystore:
    return generate_keystore("bob", PASSPHRASE, created_at=1, **FAST_KDF)


@pytest.fixture(scope="module")
def alice_keystore() -> Keystore:
    return generate_keystore("alice", PASSPHRASE, created_at=1, **FAST_KDF)


@pytest.fixture(scope="module")
def replacement_rsa_pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    return (
        key.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("ascii")
    )


@pytest.fixture(scope="module")
def replacement_ed25519_b64() -> str:
    key = ed25519.Ed25519PrivateKey.generate()
    return base64.b64encode(
        key.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
    ).decode("ascii")


def _set_tofu_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    path = tmp_path / "tofu.json"
    monkeypatch.setattr("securechat.cli.default_tofu_path", lambda: path)
    return path


def _formatted(fingerprint: str) -> str:
    return " ".join(fingerprint[index : index + 4] for index in range(0, len(fingerprint), 4))


def _register_with_keys(
    url: str,
    username: str,
    keystore: Keystore,
) -> tuple[ApiClient, Session]:
    client = ApiClient(url)
    assert client.register(username, SERVER_PASSWORD) == username
    session = client.login(username, SERVER_PASSWORD)
    assert client.publish_keys(session.token, **server_key_payload(keystore)) == username
    return client, session


def _confirm_with(monkeypatch: pytest.MonkeyPatch, answer: str) -> list[str]:
    prompts: list[str] = []

    def confirm(prompt: str = "") -> str:
        prompts.append(prompt)
        return answer

    monkeypatch.setattr("builtins.input", confirm)
    return prompts


def _unexpected_prompt(prompt: str = "") -> str:
    raise AssertionError("no confirmation prompt expected")


def test_fingerprint_fetches_keys_from_server_and_pins_on_confirmation(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    server: InProcessServer,
    bob_keystore: Keystore,
) -> None:
    tofu_path = _set_tofu_path(monkeypatch, tmp_path)
    _register_with_keys(server.url, "bob", bob_keystore)
    prompts = _confirm_with(monkeypatch, "yes")
    expected = PeerPublicKeys.from_keystore(bob_keystore)

    assert main(["fingerprint", "bob", "--server", server.url]) == EXIT_OK
    captured = capsys.readouterr()
    assert len(prompts) == 1
    assert "first use for bob" in captured.out
    assert f"fingerprint: {_formatted(expected.fingerprint())}" in captured.out
    assert "pinned fingerprint for bob" in captured.out
    pinned = TofuStore.load(tofu_path).get("bob")
    assert pinned is not None
    assert pinned.fingerprint == expected.fingerprint()
    assert SERVER_PASSWORD not in captured.out + captured.err


def test_fingerprint_declined_confirmation_does_not_pin(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    server: InProcessServer,
    bob_keystore: Keystore,
) -> None:
    tofu_path = _set_tofu_path(monkeypatch, tmp_path)
    _register_with_keys(server.url, "bob", bob_keystore)
    prompts = _confirm_with(monkeypatch, "no")

    code = main(["fingerprint", "bob", "--server", server.url])
    captured = capsys.readouterr()
    assert code == EXIT_ERROR
    assert len(prompts) == 1
    assert "first use for bob" in captured.out
    assert "fingerprint not pinned; confirmation declined" in captured.err
    assert TofuStore.load(tofu_path).get("bob") is None


def test_fingerprint_second_run_with_same_key_succeeds(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    server: InProcessServer,
    bob_keystore: Keystore,
) -> None:
    tofu_path = _set_tofu_path(monkeypatch, tmp_path)
    _register_with_keys(server.url, "bob", bob_keystore)
    _confirm_with(monkeypatch, "yes")
    assert main(["fingerprint", "bob", "--server", server.url]) == EXIT_OK
    capsys.readouterr()

    monkeypatch.setattr("builtins.input", _unexpected_prompt)
    assert main(["fingerprint", "bob", "--server", server.url]) == EXIT_OK
    captured = capsys.readouterr()
    assert "matches the pinned fingerprint" in captured.out
    pinned = TofuStore.load(tofu_path).get("bob")
    assert pinned is not None
    assert pinned.fingerprint == PeerPublicKeys.from_keystore(bob_keystore).fingerprint()


def test_fingerprint_changed_rsa_key_fails(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    server: InProcessServer,
    bob_keystore: Keystore,
    replacement_rsa_pem: str,
) -> None:
    tofu_path = _set_tofu_path(monkeypatch, tmp_path)
    client, session = _register_with_keys(server.url, "bob", bob_keystore)
    _confirm_with(monkeypatch, "yes")
    assert main(["fingerprint", "bob", "--server", server.url]) == EXIT_OK
    capsys.readouterr()

    payload = server_key_payload(bob_keystore)
    payload["rsa_public_pem"] = replacement_rsa_pem
    assert client.publish_keys(session.token, **payload) == "bob"
    monkeypatch.setattr("builtins.input", _unexpected_prompt)

    code = main(["fingerprint", "bob", "--server", server.url])
    captured = capsys.readouterr()
    assert code == EXIT_ERROR
    assert "fingerprint changed, refusing to continue until verified" in captured.err
    assert "verify out of band, then reset" in captured.err
    pinned = TofuStore.load(tofu_path).get("bob")
    assert pinned is not None
    assert pinned.fingerprint == PeerPublicKeys.from_keystore(bob_keystore).fingerprint()


def test_fingerprint_changed_ed25519_key_fails(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    server: InProcessServer,
    bob_keystore: Keystore,
    replacement_ed25519_b64: str,
) -> None:
    tofu_path = _set_tofu_path(monkeypatch, tmp_path)
    client, session = _register_with_keys(server.url, "bob", bob_keystore)
    _confirm_with(monkeypatch, "yes")
    assert main(["fingerprint", "bob", "--server", server.url]) == EXIT_OK
    capsys.readouterr()

    payload = server_key_payload(bob_keystore)
    payload["ed25519_public_b64"] = replacement_ed25519_b64
    assert client.publish_keys(session.token, **payload) == "bob"
    monkeypatch.setattr("builtins.input", _unexpected_prompt)

    code = main(["fingerprint", "bob", "--server", server.url])
    captured = capsys.readouterr()
    assert code == EXIT_ERROR
    assert "fingerprint changed, refusing to continue until verified" in captured.err
    assert "verify out of band, then reset" in captured.err
    pinned = TofuStore.load(tofu_path).get("bob")
    assert pinned is not None
    assert pinned.fingerprint == PeerPublicKeys.from_keystore(bob_keystore).fingerprint()


def test_fingerprint_unknown_user_gives_clear_error(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    server: InProcessServer,
) -> None:
    tofu_path = _set_tofu_path(monkeypatch, tmp_path)
    monkeypatch.setattr("builtins.input", _unexpected_prompt)

    code = main(["fingerprint", "nobody", "--server", server.url])
    captured = capsys.readouterr()
    assert code == EXIT_ERROR
    assert "error: no published keys for this user" in captured.err
    assert "Traceback" not in captured.err
    assert TofuStore.load(tofu_path).get("nobody") is None


def test_fingerprint_unreachable_server_gives_clear_error(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _set_tofu_path(monkeypatch, tmp_path)
    port = _free_port()
    monkeypatch.setattr("builtins.input", _unexpected_prompt)

    code = main(["fingerprint", "bob", "--server", f"http://127.0.0.1:{port}"])
    captured = capsys.readouterr()
    assert code == EXIT_ERROR
    assert "error: could not reach server" in captured.err
    assert "Traceback" not in captured.err


def test_fingerprint_server_end_to_end_send_receive(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    server: InProcessServer,
    alice_keystore: Keystore,
    bob_keystore: Keystore,
) -> None:
    alice_path = tmp_path / "alice.json"
    bob_path = tmp_path / "bob.json"
    save_keystore(alice_path, alice_keystore)
    save_keystore(bob_path, bob_keystore)
    session_path = tmp_path / "sessions.json"
    tofu_path = tmp_path / "tofu.json"
    counter_path = tmp_path / "counters.json"
    replay_path = tmp_path / "replay.json"
    monkeypatch.setattr("securechat.cli.default_session_path", lambda: session_path)
    monkeypatch.setattr("securechat.cli.default_tofu_path", lambda: tofu_path)
    monkeypatch.setattr("securechat.cli.default_counter_path", lambda: counter_path)
    monkeypatch.setattr("securechat.cli.default_replay_path", lambda: replay_path)

    def fake_getpass(prompt: str = "") -> str:
        if "Keystore passphrase" in prompt:
            return PASSPHRASE
        return SERVER_PASSWORD

    monkeypatch.setattr("securechat.cli.getpass.getpass", fake_getpass)

    assert (
        main(
            [
                "register",
                "--keystore",
                str(bob_path),
                "--username",
                "bob",
                "--server",
                server.url,
            ]
        )
        == EXIT_OK
    )
    assert (
        main(
            [
                "register",
                "--keystore",
                str(alice_path),
                "--username",
                "alice",
                "--server",
                server.url,
            ]
        )
        == EXIT_OK
    )

    answers = iter(["yes", "yes"])
    prompts: list[str] = []

    def confirm(prompt: str = "") -> str:
        prompts.append(prompt)
        try:
            return next(answers)
        except StopIteration:
            raise AssertionError(f"unexpected confirmation prompt: {prompt}") from None

    monkeypatch.setattr("builtins.input", confirm)

    assert (
        main(
            [
                "fingerprint",
                "bob",
                "--keystore",
                str(alice_path),
                "--server",
                server.url,
            ]
        )
        == EXIT_OK
    )
    assert (
        main(
            [
                "fingerprint",
                "alice",
                "--keystore",
                str(bob_path),
                "--server",
                server.url,
            ]
        )
        == EXIT_OK
    )
    assert len(prompts) == 2
    store = TofuStore.load(tofu_path)
    bob_pinned = store.get("bob")
    alice_pinned = store.get("alice")
    assert bob_pinned is not None
    assert bob_pinned.fingerprint == PeerPublicKeys.from_keystore(bob_keystore).fingerprint()
    assert alice_pinned is not None
    assert alice_pinned.fingerprint == PeerPublicKeys.from_keystore(alice_keystore).fingerprint()

    inbox_codes: list[int] = []
    inbox_errors: list[BaseException] = []

    def run_bob_inbox() -> None:
        try:
            inbox_codes.append(
                main(
                    [
                        "inbox",
                        "--keystore",
                        str(bob_path),
                        "--server",
                        server.url,
                        "--once",
                    ]
                )
            )
        except BaseException as exc:  # pragma: no cover - surfaced below
            inbox_errors.append(exc)

    inbox_thread = threading.Thread(
        target=run_bob_inbox,
        name="fingerprint-e2e-bob-inbox",
        daemon=True,
    )
    inbox_thread.start()
    try:
        deadline = time.monotonic() + 10
        while not server.app.state.relay.is_online("bob"):
            if inbox_errors:
                raise inbox_errors[0]
            if not inbox_thread.is_alive():
                raise AssertionError("bob inbox exited before connecting")
            if time.monotonic() > deadline:
                raise AssertionError("bob inbox did not connect to the relay")
            time.sleep(0.02)

        send_code = main(
            [
                "send",
                "bob",
                MESSAGE,
                "--keystore",
                str(alice_path),
                "--server",
                server.url,
            ]
        )
        assert send_code == EXIT_OK
        inbox_thread.join(timeout=15)
        assert not inbox_thread.is_alive(), "bob inbox did not exit after one message"
    finally:
        if inbox_thread.is_alive():
            inbox_thread.join(timeout=5)

    if inbox_errors:
        raise inbox_errors[0]
    assert inbox_codes == [EXIT_OK]
    captured = capsys.readouterr()
    assert "first use for bob" in captured.out
    assert "first use for alice" in captured.out
    assert f"alice: {MESSAGE}" in captured.out
    assert PASSPHRASE not in captured.out + captured.err
    assert SERVER_PASSWORD not in captured.out + captured.err
    assert SessionStore.load(session_path).get_valid(server.url, "alice") is not None
    assert SessionStore.load(session_path).get_valid(server.url, "bob") is not None

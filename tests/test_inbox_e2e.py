"""End-to-end inbox test running the real FastAPI relay app in-process."""

from __future__ import annotations

import logging
import socket
import threading
import time
from pathlib import Path
from urllib.request import urlopen

import pytest
import uvicorn

from securechat.cli import EXIT_OK, main
from securechat.client import ApiClient
from securechat.fingerprints import PeerPublicKeys
from securechat.key_exchange import server_key_payload
from securechat.keystore import Keystore, generate_keystore, save_keystore
from securechat.server.app import create_app
from securechat.server.config import Settings
from securechat.server.security import Argon2Params
from securechat.session import SessionStore
from securechat.tofu import TofuStore

PASSPHRASE = "keystore passphrase"
SERVER_PASSWORD = "correct horse battery"
CANARY = "CANARY-9f3b"
MESSAGE = f"{CANARY} secret end-to-end message"
FAST_ARGON2 = Argon2Params(time_cost=1, memory_cost_kib=8, parallelism=1)


class _LogCapture(logging.Handler):
    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.messages: list[str] = []
        self.setFormatter(logging.Formatter("%(levelname)s %(name)s %(message)s"))

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(self.format(record))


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


def _generate_keystore(username: str) -> Keystore:
    return generate_keystore(
        username,
        PASSPHRASE,
        time_cost=1,
        memory_cost_kib=8192,
        parallelism=1,
        created_at=1,
    )


def test_inbox_end_to_end_plaintext_never_reaches_server_storage_or_logs(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    port = _free_port()
    server_url = f"http://127.0.0.1:{port}"
    settings = Settings(
        db_path=str(tmp_path / "server.db"),
        argon2=FAST_ARGON2,
    )
    app = create_app(settings)

    log_handler = _LogCapture()
    root_logger = logging.getLogger()
    uvicorn_error = logging.getLogger("uvicorn.error")
    uvicorn_access = logging.getLogger("uvicorn.access")
    root_logger.addHandler(log_handler)
    uvicorn_error.addHandler(log_handler)
    uvicorn_access.addHandler(log_handler)

    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        log_level="info",
        access_log=True,
        log_config=None,
    )
    server = uvicorn.Server(config)
    server_thread = threading.Thread(target=server.run, name="e2e-server", daemon=True)
    server_thread.start()
    inbox_thread: threading.Thread | None = None
    try:
        _wait_for_server(server, server_url)

        alice_keystore = _generate_keystore("alice")
        bob_keystore = _generate_keystore("bob")
        alice_keystore_path = tmp_path / "alice.json"
        bob_keystore_path = tmp_path / "bob.json"
        save_keystore(alice_keystore_path, alice_keystore)
        save_keystore(bob_keystore_path, bob_keystore)

        sessions = []
        for username, keystore in (
            ("alice", alice_keystore),
            ("bob", bob_keystore),
        ):
            client = ApiClient(server_url)
            assert client.register(username, SERVER_PASSWORD) == username
            session = client.login(username, SERVER_PASSWORD)
            assert client.me(session.token) == username
            assert (
                client.publish_keys(
                    session.token,
                    **server_key_payload(keystore),
                )
                == username
            )
            sessions.append(session)

        session_path = tmp_path / "sessions.json"
        tofu_path = tmp_path / "tofu.json"
        counter_path = tmp_path / "counters.json"
        replay_path = tmp_path / "replay.json"
        SessionStore(sessions).save(session_path)
        tofu = TofuStore()
        tofu.repin(PeerPublicKeys.from_keystore(alice_keystore))
        tofu.repin(PeerPublicKeys.from_keystore(bob_keystore))
        tofu.save(tofu_path)

        monkeypatch.setattr("securechat.cli.default_session_path", lambda: session_path)
        monkeypatch.setattr("securechat.cli.default_tofu_path", lambda: tofu_path)
        monkeypatch.setattr("securechat.cli.default_counter_path", lambda: counter_path)
        monkeypatch.setattr("securechat.cli.default_replay_path", lambda: replay_path)
        monkeypatch.setattr("securechat.cli.getpass.getpass", lambda prompt="": PASSPHRASE)

        inbox_codes: list[int] = []
        inbox_errors: list[BaseException] = []

        def run_bob_inbox() -> None:
            try:
                inbox_codes.append(
                    main(
                        [
                            "inbox",
                            "--keystore",
                            str(bob_keystore_path),
                            "--server",
                            server_url,
                            "--once",
                        ]
                    )
                )
            except BaseException as exc:  # pragma: no cover - surfaced below
                inbox_errors.append(exc)

        inbox_thread = threading.Thread(
            target=run_bob_inbox,
            name="e2e-bob-inbox",
            daemon=True,
        )
        inbox_thread.start()

        deadline = time.monotonic() + 10
        while not app.state.relay.is_online("bob"):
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
                str(alice_keystore_path),
                "--server",
                server_url,
            ]
        )
        assert send_code == EXIT_OK

        inbox_thread.join(timeout=15)
        assert not inbox_thread.is_alive(), "bob inbox did not exit after one message"
        if inbox_errors:
            raise inbox_errors[0]
        assert inbox_codes == [EXIT_OK]

        captured = capsys.readouterr()
        assert f"alice: {MESSAGE}" in captured.out
        assert CANARY not in captured.err

        _stop_server(server, server_thread)
        assert not server_thread.is_alive()

        log_text = "\n".join(log_handler.messages)
        assert log_handler.messages, "server logs were not captured"
        assert CANARY not in log_text

        db_path = Path(settings.db_path)
        assert db_path.exists()
        db_files = list(db_path.parent.glob(f"{db_path.name}*"))
        assert db_files
        for path in db_files:
            assert CANARY.encode("utf-8") not in path.read_bytes()
    finally:
        if server_thread.is_alive():
            _stop_server(server, server_thread)
        if inbox_thread is not None and inbox_thread.is_alive():
            inbox_thread.join(timeout=5)
        root_logger.removeHandler(log_handler)
        uvicorn_error.removeHandler(log_handler)
        uvicorn_access.removeHandler(log_handler)

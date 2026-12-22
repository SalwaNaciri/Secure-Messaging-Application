"""Tests for the register/login CLI flows."""

from __future__ import annotations

import io
import json
from collections.abc import Callable
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request

import pytest

from securechat.cli import EXIT_ERROR, EXIT_OK, main
from securechat.keystore import generate_keystore, save_keystore
from securechat.session import SessionStore

PASSWORD = "correct horse battery"
TOKEN = "secret-session-token"
SERVER = "http://127.0.0.1:8443"
NORMALIZED_SERVER = "http://127.0.0.1:8443"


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


def _json_response(status: int, payload: object) -> FakeResponse:
    return FakeResponse(status, json.dumps(payload).encode("utf-8"))


def _http_error(status: int, request: Request, payload: object) -> HTTPError:
    body = json.dumps(payload).encode("utf-8")
    return HTTPError(request.full_url, status, "error", {}, io.BytesIO(body))


@pytest.fixture(scope="module")
def keystore_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    path = tmp_path_factory.mktemp("auth-cli") / "keystore.json"
    keystore = generate_keystore(
        "alice",
        "keystore passphrase",
        time_cost=1,
        memory_cost_kib=8192,
        parallelism=1,
        created_at=1,
    )
    save_keystore(path, keystore)
    return path


def _set_prompts(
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


def _install_server(
    monkeypatch: pytest.MonkeyPatch,
    routes: dict[str, Callable[[Request], FakeResponse]],
) -> list[Request]:
    calls: list[Request] = []

    def fake_urlopen(request: Request, timeout: float) -> FakeResponse:
        calls.append(request)
        path = urlparse(request.full_url).path
        if path not in routes:
            raise AssertionError(f"unexpected request path: {path}")
        return routes[path](request)

    monkeypatch.setattr("securechat.client.urlopen", fake_urlopen)
    return calls


def _session_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    path = tmp_path / "sessions.json"
    monkeypatch.setattr("securechat.cli.default_session_path", lambda: path)
    return path


def _successful_auth_routes() -> dict[str, Callable[[Request], FakeResponse]]:
    def register(request: Request) -> FakeResponse:
        assert request.get_method() == "POST"
        assert json.loads(request.data) == {"username": "alice", "password": PASSWORD}
        return _json_response(201, {"username": "alice"})

    def login(request: Request) -> FakeResponse:
        assert request.get_method() == "POST"
        assert json.loads(request.data) == {"username": "alice", "password": PASSWORD}
        return _json_response(
            200,
            {"token": TOKEN, "token_type": "bearer", "expires_at": 2_000_000_000},
        )

    def me(request: Request) -> FakeResponse:
        assert request.get_header("Authorization") == f"Bearer {TOKEN}"
        return _json_response(200, {"username": "alice"})

    def keys(request: Request) -> FakeResponse:
        assert request.get_method() == "PUT"
        assert request.get_header("Authorization") == f"Bearer {TOKEN}"
        payload = json.loads(request.data)
        assert set(payload) == {"rsa_public_pem", "ed25519_public_b64"}
        assert payload["rsa_public_pem"].startswith("-----BEGIN PUBLIC KEY-----")
        assert payload["rsa_public_pem"].endswith("-----END PUBLIC KEY-----\n")
        return _json_response(200, {"username": "alice", "status": "published"})

    return {"/register": register, "/login": login, "/me": me, "/keys": keys}


def test_register_logs_in_and_saves_session_without_secrets(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    keystore_path: Path,
) -> None:
    session_path = _session_file(monkeypatch, tmp_path)
    prompts = _set_prompts(monkeypatch, PASSWORD, PASSWORD)
    calls = _install_server(monkeypatch, _successful_auth_routes())
    code = main(
        [
            "register",
            "--username",
            "alice",
            "--keystore",
            str(keystore_path),
            "--server",
            f"{SERVER}/",
        ]
    )
    captured = capsys.readouterr()
    assert code == EXIT_OK
    assert [urlparse(request.full_url).path for request in calls] == [
        "/register",
        "/login",
        "/me",
        "/keys",
    ]
    assert prompts == ["Server password: ", "Confirm server password: "]
    assert "registered: alice" in captured.out
    assert "keys published: alice" in captured.out
    assert "logged in: alice" in captured.out
    assert PASSWORD not in captured.out + captured.err
    assert TOKEN not in captured.out + captured.err
    session = SessionStore.load(session_path).get(NORMALIZED_SERVER, "alice")
    assert session is not None
    assert session.token == TOKEN
    assert session.expires_at == 2_000_000_000


def test_register_rejects_mismatched_passwords_before_network(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    keystore_path: Path,
) -> None:
    session_path = _session_file(monkeypatch, tmp_path)
    _set_prompts(monkeypatch, "first-secret-password", "second-secret-password")

    def fail_urlopen(request: Request, timeout: float) -> FakeResponse:
        raise AssertionError("network must not be called")

    monkeypatch.setattr("securechat.client.urlopen", fail_urlopen)
    code = main(
        [
            "register",
            "--username",
            "alice",
            "--keystore",
            str(keystore_path),
            "--server",
            SERVER,
        ]
    )
    captured = capsys.readouterr()
    assert code == EXIT_ERROR
    assert "server passwords do not match" in captured.err
    assert "first-secret-password" not in captured.out + captured.err
    assert "second-secret-password" not in captured.out + captured.err
    assert not session_path.exists()


def test_register_rejects_short_password_before_network(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    keystore_path: Path,
) -> None:
    session_path = _session_file(monkeypatch, tmp_path)
    _set_prompts(monkeypatch, "badpass", "badpass")

    def fail_urlopen(request: Request, timeout: float) -> FakeResponse:
        raise AssertionError("network must not be called")

    monkeypatch.setattr("securechat.client.urlopen", fail_urlopen)
    code = main(
        [
            "register",
            "--username",
            "alice",
            "--keystore",
            str(keystore_path),
            "--server",
            SERVER,
        ]
    )
    captured = capsys.readouterr()
    assert code == EXIT_ERROR
    assert "12-1024 characters" in captured.err
    assert "badpass" not in captured.out + captured.err
    assert not session_path.exists()


def test_register_maps_validation_error_without_echoing_password(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    keystore_path: Path,
) -> None:
    session_path = _session_file(monkeypatch, tmp_path)
    _set_prompts(monkeypatch, PASSWORD, PASSWORD)

    def register(request: Request) -> FakeResponse:
        raise _http_error(422, request, {"detail": [{"input": PASSWORD}]})

    calls = _install_server(monkeypatch, {"/register": register})
    code = main(
        [
            "register",
            "--username",
            "alice",
            "--keystore",
            str(keystore_path),
            "--server",
            SERVER,
        ]
    )
    captured = capsys.readouterr()
    assert code == EXIT_ERROR
    assert "server rejected registration details" in captured.err
    assert PASSWORD not in captured.out + captured.err
    assert len(calls) == 1
    assert not session_path.exists()


def test_register_keystore_identity_must_match(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    keystore_path: Path,
) -> None:
    session_path = _session_file(monkeypatch, tmp_path)

    def fail_getpass(prompt: str = "") -> str:
        raise AssertionError("password prompt must not be shown")

    def fail_urlopen(request: Request, timeout: float) -> FakeResponse:
        raise AssertionError("network must not be called")

    monkeypatch.setattr("securechat.cli.getpass.getpass", fail_getpass)
    monkeypatch.setattr("securechat.client.urlopen", fail_urlopen)
    code = main(
        [
            "register",
            "--username",
            "bob",
            "--keystore",
            str(keystore_path),
            "--server",
            SERVER,
        ]
    )
    captured = capsys.readouterr()
    assert code == EXIT_ERROR
    assert "keystore username is 'alice', not 'bob'" in captured.err
    assert not session_path.exists()


def test_register_reports_login_failure_after_account_creation(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    keystore_path: Path,
) -> None:
    session_path = _session_file(monkeypatch, tmp_path)
    _set_prompts(monkeypatch, PASSWORD, PASSWORD)
    routes = _successful_auth_routes()

    def failed_login(request: Request) -> FakeResponse:
        raise _http_error(401, request, {"detail": PASSWORD})

    routes["/login"] = failed_login
    calls = _install_server(monkeypatch, routes)
    code = main(
        [
            "register",
            "--username",
            "alice",
            "--keystore",
            str(keystore_path),
            "--server",
            SERVER,
        ]
    )
    captured = capsys.readouterr()
    assert code == EXIT_ERROR
    assert "account registered, but login failed: invalid username or password" in captured.err
    assert PASSWORD not in captured.out + captured.err
    assert [urlparse(request.full_url).path for request in calls] == ["/register", "/login"]
    assert not session_path.exists()


def test_register_reports_key_publication_failure_without_saving_session(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    keystore_path: Path,
) -> None:
    session_path = _session_file(monkeypatch, tmp_path)
    _set_prompts(monkeypatch, PASSWORD, PASSWORD)
    routes = _successful_auth_routes()

    def failed_keys(request: Request) -> FakeResponse:
        raise _http_error(422, request, {"detail": [{"input": PASSWORD}]})

    routes["/keys"] = failed_keys
    calls = _install_server(monkeypatch, routes)
    code = main(
        [
            "register",
            "--username",
            "alice",
            "--keystore",
            str(keystore_path),
            "--server",
            SERVER,
        ]
    )
    captured = capsys.readouterr()
    assert code == EXIT_ERROR
    assert "account registered, but key publication failed" in captured.err
    assert PASSWORD not in captured.out + captured.err
    assert TOKEN not in captured.out + captured.err
    assert [urlparse(request.full_url).path for request in calls] == [
        "/register",
        "/login",
        "/me",
        "/keys",
    ]
    assert not session_path.exists()


def test_login_saves_session_without_secrets(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    keystore_path: Path,
) -> None:
    session_path = _session_file(monkeypatch, tmp_path)
    prompts = _set_prompts(monkeypatch, PASSWORD)
    routes = {
        "/login": _successful_auth_routes()["/login"],
        "/me": _successful_auth_routes()["/me"],
    }
    calls = _install_server(monkeypatch, routes)
    code = main(
        [
            "login",
            "--username",
            "alice",
            "--keystore",
            str(keystore_path),
            "--server",
            SERVER,
        ]
    )
    captured = capsys.readouterr()
    assert code == EXIT_OK
    assert prompts == ["Server password: "]
    assert [urlparse(request.full_url).path for request in calls] == ["/login", "/me"]
    assert "logged in: alice" in captured.out
    assert PASSWORD not in captured.out + captured.err
    assert TOKEN not in captured.out + captured.err
    session = SessionStore.load(session_path).get(NORMALIZED_SERVER, "alice")
    assert session is not None
    assert session.token == TOKEN


def test_login_maps_invalid_credentials_safely(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    keystore_path: Path,
) -> None:
    session_path = _session_file(monkeypatch, tmp_path)
    _set_prompts(monkeypatch, PASSWORD)

    def login(request: Request) -> FakeResponse:
        raise _http_error(401, request, {"detail": PASSWORD})

    calls = _install_server(monkeypatch, {"/login": login})
    code = main(
        [
            "login",
            "--username",
            "alice",
            "--keystore",
            str(keystore_path),
            "--server",
            SERVER,
        ]
    )
    captured = capsys.readouterr()
    assert code == EXIT_ERROR
    assert "invalid username or password" in captured.err
    assert PASSWORD not in captured.out + captured.err
    assert len(calls) == 1
    assert not session_path.exists()


def test_login_rejects_different_confirmed_username(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    keystore_path: Path,
) -> None:
    session_path = _session_file(monkeypatch, tmp_path)
    _set_prompts(monkeypatch, PASSWORD)
    routes = _successful_auth_routes()
    routes["/me"] = lambda request: _json_response(200, {"username": "bob"})
    _install_server(monkeypatch, {"/login": routes["/login"], "/me": routes["/me"]})
    code = main(
        [
            "login",
            "--username",
            "alice",
            "--keystore",
            str(keystore_path),
            "--server",
            SERVER,
        ]
    )
    captured = capsys.readouterr()
    assert code == EXIT_ERROR
    assert "server returned a different username" in captured.err
    assert TOKEN not in captured.out + captured.err
    assert not session_path.exists()


def test_login_requires_matching_keystore(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def fail_getpass(prompt: str = "") -> str:
        raise AssertionError("password prompt must not be shown")

    monkeypatch.setattr("securechat.cli.getpass.getpass", fail_getpass)
    code = main(
        [
            "login",
            "--username",
            "alice",
            "--keystore",
            str(tmp_path / "missing.json"),
            "--server",
            SERVER,
        ]
    )
    captured = capsys.readouterr()
    assert code == EXIT_ERROR
    assert "could not load keystore" in captured.err


def test_login_does_not_overwrite_corrupt_session_store(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    keystore_path: Path,
) -> None:
    session_path = _session_file(monkeypatch, tmp_path)
    session_path.write_text("not json", encoding="utf-8")
    _set_prompts(monkeypatch, PASSWORD)
    routes = _successful_auth_routes()
    _install_server(monkeypatch, {"/login": routes["/login"], "/me": routes["/me"]})
    code = main(
        [
            "login",
            "--username",
            "alice",
            "--keystore",
            str(keystore_path),
            "--server",
            SERVER,
        ]
    )
    captured = capsys.readouterr()
    assert code == EXIT_ERROR
    assert "could not save session" in captured.err
    assert TOKEN not in captured.out + captured.err
    assert PASSWORD not in captured.out + captured.err
    assert session_path.read_text(encoding="utf-8") == "not json"


def test_login_maps_network_failure_safely(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    keystore_path: Path,
) -> None:
    session_path = _session_file(monkeypatch, tmp_path)
    _set_prompts(monkeypatch, PASSWORD)

    def fail_urlopen(request: Request, timeout: float) -> FakeResponse:
        raise URLError("connection refused")

    monkeypatch.setattr("securechat.client.urlopen", fail_urlopen)
    code = main(
        [
            "login",
            "--username",
            "alice",
            "--keystore",
            str(keystore_path),
            "--server",
            SERVER,
        ]
    )
    captured = capsys.readouterr()
    assert code == EXIT_ERROR
    assert "could not reach server" in captured.err
    assert PASSWORD not in captured.out + captured.err
    assert not session_path.exists()

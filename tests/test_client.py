"""Tests for the REST authentication client."""

from __future__ import annotations

import io
import json
from collections.abc import Callable
from urllib.error import HTTPError, URLError
from urllib.request import Request

import pytest

from securechat.client import (
    MAX_RESPONSE_BYTES,
    ApiClient,
    ApiError,
    ClientValidationError,
    NetworkError,
)
from securechat.session import Session

PASSWORD = "correct horse battery"
SERVER = "http://127.0.0.1:8443"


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


def _http_error(status: int, request: Request, body: bytes = b"") -> HTTPError:
    return HTTPError(request.full_url, status, "error", {}, io.BytesIO(body))


def _install_urlopen(
    monkeypatch: pytest.MonkeyPatch,
    responder: Callable[[Request], FakeResponse],
) -> list[tuple[Request, float]]:
    calls: list[tuple[Request, float]] = []

    def fake_urlopen(request: Request, timeout: float) -> FakeResponse:
        calls.append((request, timeout))
        return responder(request)

    monkeypatch.setattr("securechat.client.urlopen", fake_urlopen)
    return calls


def test_client_normalizes_server_url_and_validates_server() -> None:
    assert ApiClient(f"{SERVER}/").server_url == SERVER
    with pytest.raises(ClientValidationError):
        ApiClient("ftp://example.test")
    with pytest.raises(ClientValidationError):
        ApiClient("http://user:password@example.test")
    with pytest.raises(ClientValidationError):
        ApiClient("http://example.test?token=secret")


def test_register_posts_username_and_password(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _install_urlopen(
        monkeypatch,
        lambda request: _json_response(201, {"username": "alice"}),
    )
    client = ApiClient(SERVER)
    assert client.register("alice", PASSWORD) == "alice"
    assert len(calls) == 1
    request, timeout = calls[0]
    assert request.get_method() == "POST"
    assert request.full_url == f"{SERVER}/register"
    assert timeout == 10.0
    assert request.get_header("Content-type") == "application/json"
    assert json.loads(request.data) == {"username": "alice", "password": PASSWORD}


@pytest.mark.parametrize(
    ("username", "password"),
    [
        ("Alice", PASSWORD),
        ("ab", PASSWORD),
        ("a" * 33, PASSWORD),
        ("bad-user", PASSWORD),
        ("alice", "too short"),
        ("alice", "x" * 1025),
    ],
)
def test_register_validates_before_network(
    monkeypatch: pytest.MonkeyPatch,
    username: str,
    password: str,
) -> None:
    def fail_urlopen(request: Request, timeout: float) -> FakeResponse:
        raise AssertionError("network must not be called")

    monkeypatch.setattr("securechat.client.urlopen", fail_urlopen)
    with pytest.raises(ClientValidationError):
        ApiClient(SERVER).register(username, password)


@pytest.mark.parametrize(
    ("status", "code", "message"),
    [
        (409, "username_taken", "username already taken"),
        (422, "invalid_request", "server rejected registration details"),
        (429, "rate_limited", "too many attempts; try again later"),
    ],
)
def test_register_maps_server_errors_without_echoing_password(
    monkeypatch: pytest.MonkeyPatch,
    status: int,
    code: str,
    message: str,
) -> None:
    body = json.dumps({"detail": [{"input": PASSWORD}]}).encode("utf-8")

    def responder(request: Request) -> FakeResponse:
        raise _http_error(status, request, body)

    _install_urlopen(monkeypatch, responder)
    with pytest.raises(ApiError) as exc_info:
        ApiClient(SERVER).register("alice", PASSWORD)
    assert exc_info.value.code == code
    assert exc_info.value.status == status
    assert str(exc_info.value) == message
    assert PASSWORD not in str(exc_info.value)


def test_register_rejects_unexpected_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_urlopen(monkeypatch, lambda request: _json_response(200, {"username": "alice"}))
    with pytest.raises(ApiError) as exc_info:
        ApiClient(SERVER).register("alice", PASSWORD)
    assert exc_info.value.code == "invalid_response"

    _install_urlopen(monkeypatch, lambda request: _json_response(201, {"username": "bob"}))
    with pytest.raises(ApiError) as exc_info:
        ApiClient(SERVER).register("alice", PASSWORD)
    assert exc_info.value.code == "invalid_response"


def test_login_posts_credentials_and_returns_hidden_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = "opaque-session-token"
    calls = _install_urlopen(
        monkeypatch,
        lambda request: _json_response(
            200,
            {"token": token, "token_type": "bearer", "expires_at": 1_900_000_000},
        ),
    )
    session = ApiClient(f"{SERVER}/").login("alice", PASSWORD)
    assert session == Session(
        server=SERVER,
        username="alice",
        token=token,
        expires_at=1_900_000_000,
    )
    assert token not in repr(session)
    request, _ = calls[0]
    assert request.get_method() == "POST"
    assert request.full_url == f"{SERVER}/login"
    assert json.loads(request.data) == {"username": "alice", "password": PASSWORD}


@pytest.mark.parametrize(
    "payload",
    [
        {},
        [],
        {"token": "", "token_type": "bearer", "expires_at": 1},
        {"token": "has space", "token_type": "bearer", "expires_at": 1},
        {"token": "token", "token_type": "mac", "expires_at": 1},
        {"token": "token", "token_type": "bearer", "expires_at": True},
        {"token": "token", "token_type": "bearer", "expires_at": "1"},
        {"token": "token", "token_type": "bearer", "expires_at": 0},
    ],
)
def test_login_rejects_invalid_session_response(
    monkeypatch: pytest.MonkeyPatch,
    payload: object,
) -> None:
    _install_urlopen(monkeypatch, lambda request: _json_response(200, payload))
    with pytest.raises(ApiError) as exc_info:
        ApiClient(SERVER).login("alice", PASSWORD)
    assert exc_info.value.code == "invalid_response"
    assert PASSWORD not in str(exc_info.value)


def test_login_maps_invalid_credentials_safely(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    body = json.dumps({"detail": f"wrong password: {PASSWORD}"}).encode("utf-8")

    def responder(request: Request) -> FakeResponse:
        raise _http_error(401, request, body)

    _install_urlopen(monkeypatch, responder)
    with pytest.raises(ApiError) as exc_info:
        ApiClient(SERVER).login("alice", PASSWORD)
    assert exc_info.value.code == "invalid_credentials"
    assert exc_info.value.status == 401
    assert str(exc_info.value) == "invalid username or password"
    assert PASSWORD not in str(exc_info.value)


def test_me_sends_bearer_token_and_returns_username(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = "opaque-session-token"
    calls = _install_urlopen(
        monkeypatch,
        lambda request: _json_response(200, {"username": "alice"}),
    )
    assert ApiClient(SERVER).me(token) == "alice"
    request, _ = calls[0]
    assert request.get_method() == "GET"
    assert request.full_url == f"{SERVER}/me"
    assert request.get_header("Authorization") == f"Bearer {token}"
    assert request.data is None


def test_me_maps_expired_session_without_leaking_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = "opaque-session-token"

    def responder(request: Request) -> FakeResponse:
        raise _http_error(401, request, token.encode("utf-8"))

    _install_urlopen(monkeypatch, responder)
    with pytest.raises(ApiError) as exc_info:
        ApiClient(SERVER).me(token)
    assert exc_info.value.code == "invalid_session"
    assert str(exc_info.value) == "session is invalid or expired"
    assert token not in str(exc_info.value)


def test_me_rejects_invalid_response(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_urlopen(monkeypatch, lambda request: _json_response(200, {"username": ""}))
    with pytest.raises(ApiError) as exc_info:
        ApiClient(SERVER).me("token")
    assert exc_info.value.code == "invalid_response"


def test_client_maps_network_json_and_size_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_urlopen(request: Request, timeout: float) -> FakeResponse:
        raise URLError("connection refused")

    monkeypatch.setattr("securechat.client.urlopen", fail_urlopen)
    with pytest.raises(NetworkError) as exc_info:
        ApiClient(SERVER).me("token")
    assert str(exc_info.value) == "could not reach server"

    _install_urlopen(monkeypatch, lambda request: FakeResponse(200, b"not json"))
    with pytest.raises(ApiError) as exc_info:
        ApiClient(SERVER).me("token")
    assert exc_info.value.code == "invalid_response"

    large_body = b"x" * (MAX_RESPONSE_BYTES + 1)
    _install_urlopen(monkeypatch, lambda request: FakeResponse(200, large_body))
    with pytest.raises(ApiError) as exc_info:
        ApiClient(SERVER).me("token")
    assert exc_info.value.code == "invalid_response"


def test_client_maps_unexpected_http_status(monkeypatch: pytest.MonkeyPatch) -> None:
    def responder(request: Request) -> FakeResponse:
        raise _http_error(500, request)

    _install_urlopen(monkeypatch, responder)
    with pytest.raises(ApiError) as exc_info:
        ApiClient(SERVER).me("token")
    assert exc_info.value.code == "server_error"
    assert exc_info.value.status == 500

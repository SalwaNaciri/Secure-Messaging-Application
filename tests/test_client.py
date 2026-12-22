"""Tests for the REST authentication client."""

from __future__ import annotations

import io
import json
from collections.abc import Callable
from urllib.error import HTTPError, URLError
from urllib.request import Request

import pytest
from websockets.exceptions import ConnectionClosedOK

from securechat.client import (
    MAX_RESPONSE_BYTES,
    ApiClient,
    ApiError,
    ClientValidationError,
    NetworkError,
)
from securechat.fingerprints import PeerPublicKeys
from securechat.key_exchange import server_key_payload
from securechat.keystore import Keystore, generate_keystore
from securechat.protocol.envelope import MessageEnvelope, encode_b64url
from securechat.session import Session

PASSWORD = "correct horse battery"
SERVER = "http://127.0.0.1:8443"
MESSAGE_ID = "550e8400-e29b-41d4-a716-446655440000"


class FakeWebSocket:
    def __init__(self, incoming: list[dict[str, object]]) -> None:
        self.incoming = list(incoming)
        self.sent: list[dict[str, object]] = []
        self.closed = False

    def __enter__(self) -> FakeWebSocket:
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.closed = True

    def send(self, payload: str) -> None:
        self.sent.append(json.loads(payload))

    def recv(self, timeout: float | None = None) -> str:
        if not self.incoming:
            raise TimeoutError
        return json.dumps(self.incoming.pop(0))


def _envelope(
    *,
    sender: str = "alice",
    recipient: str = "bob",
    **overrides: object,
) -> MessageEnvelope:
    data: dict[str, object] = {
        "version": 1,
        "sender_id": sender,
        "recipient_id": recipient,
        "message_id": MESSAGE_ID,
        "counter": 0,
        "timestamp": 1765929600000,
        "nonce": encode_b64url(b"\x01" * 12),
        "wrapped_key": encode_b64url(b"\x02" * 384),
        "ciphertext": encode_b64url(b"ciphertext"),
        "tag": encode_b64url(b"\x03" * 16),
        "signature": encode_b64url(b"\x04" * 64),
        "sender_key_id": "a" * 64,
        "recipient_key_id": "b" * 64,
    }
    data.update(overrides)
    return MessageEnvelope.from_dict(data)


@pytest.fixture(scope="module")
def key_keystore() -> Keystore:
    return generate_keystore(
        "bob",
        "keystore passphrase",
        time_cost=1,
        memory_cost_kib=8192,
        parallelism=1,
        created_at=1,
    )


@pytest.fixture(scope="module")
def key_keystore_payload(key_keystore: Keystore) -> dict[str, str]:
    return server_key_payload(key_keystore)


def _install_ws(
    monkeypatch: pytest.MonkeyPatch,
    connection: FakeWebSocket,
) -> list[tuple[str, dict[str, object]]]:
    calls: list[tuple[str, dict[str, object]]] = []

    def fake_connect(uri: str, **kwargs: object) -> FakeWebSocket:
        calls.append((uri, kwargs))
        return connection

    monkeypatch.setattr("securechat.client.ws_connect", fake_connect)
    return calls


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


def test_publish_keys_sends_bearer_and_key_payload(
    monkeypatch: pytest.MonkeyPatch,
    key_keystore_payload: dict[str, str],
) -> None:
    calls = _install_urlopen(
        monkeypatch,
        lambda request: _json_response(200, {"username": "alice", "status": "published"}),
    )
    username = ApiClient(SERVER).publish_keys(
        "session-token",
        **key_keystore_payload,
    )
    assert username == "alice"
    request, _ = calls[0]
    assert request.get_method() == "PUT"
    assert request.full_url == f"{SERVER}/keys"
    assert request.get_header("Authorization") == "Bearer session-token"
    assert json.loads(request.data) == key_keystore_payload


def test_publish_keys_maps_errors_and_rejects_bad_ack(
    monkeypatch: pytest.MonkeyPatch,
    key_keystore_payload: dict[str, str],
) -> None:
    def responder(request: Request) -> FakeResponse:
        raise _http_error(422, request, json.dumps({"detail": "bad key"}).encode("utf-8"))

    _install_urlopen(monkeypatch, responder)
    with pytest.raises(ApiError) as exc_info:
        ApiClient(SERVER).publish_keys("session-token", **key_keystore_payload)
    assert exc_info.value.code == "invalid_request"
    assert str(exc_info.value) == "server rejected public keys"

    _install_urlopen(
        monkeypatch,
        lambda request: _json_response(200, {"username": "alice", "status": "wrong"}),
    )
    with pytest.raises(ApiError) as exc_info:
        ApiClient(SERVER).publish_keys("session-token", **key_keystore_payload)
    assert exc_info.value.code == "invalid_response"


def test_publish_keys_validates_before_network(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_urlopen(request: Request, timeout: float) -> FakeResponse:
        raise AssertionError("network must not be called")

    monkeypatch.setattr("securechat.client.urlopen", fail_urlopen)
    client = ApiClient(SERVER)
    with pytest.raises(ClientValidationError):
        client.publish_keys("bad token", rsa_public_pem="pem", ed25519_public_b64="key")
    with pytest.raises(ClientValidationError):
        client.publish_keys("token", rsa_public_pem="", ed25519_public_b64="key")
    with pytest.raises(ClientValidationError):
        client.publish_keys("token", rsa_public_pem="pem", ed25519_public_b64="")


def test_lookup_keys_fetches_and_converts_published_keys(
    monkeypatch: pytest.MonkeyPatch,
    key_keystore: Keystore,
    key_keystore_payload: dict[str, str],
) -> None:
    response = {
        "username": "bob",
        **key_keystore_payload,
        "updated_at": 123,
    }
    calls = _install_urlopen(monkeypatch, lambda request: _json_response(200, response))
    peer = ApiClient(SERVER).lookup_keys("bob")
    assert isinstance(peer, PeerPublicKeys)
    assert peer == PeerPublicKeys.from_keystore(key_keystore)
    request, _ = calls[0]
    assert request.get_method() == "GET"
    assert request.full_url == f"{SERVER}/keys/bob"
    assert request.get_header("Authorization") is None


def test_lookup_keys_maps_not_found_and_invalid_responses(
    monkeypatch: pytest.MonkeyPatch,
    key_keystore_payload: dict[str, str],
) -> None:
    def not_found(request: Request) -> FakeResponse:
        raise _http_error(404, request)

    _install_urlopen(monkeypatch, not_found)
    with pytest.raises(ApiError) as exc_info:
        ApiClient(SERVER).lookup_keys("bob")
    assert exc_info.value.code == "unknown_key"
    assert str(exc_info.value) == "no published keys for this user"

    invalid_responses: list[object] = [
        {"username": "alice", **key_keystore_payload},
        {"username": "bob", "rsa_public_pem": "bad", "ed25519_public_b64": "bad"},
        [],
    ]
    for response in invalid_responses:
        _install_urlopen(monkeypatch, lambda request, body=response: _json_response(200, body))
        with pytest.raises(ApiError) as exc_info:
            ApiClient(SERVER).lookup_keys("bob")
        assert exc_info.value.code == "invalid_response"


def test_lookup_keys_validates_username_before_network(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_urlopen(request: Request, timeout: float) -> FakeResponse:
        raise AssertionError("network must not be called")

    monkeypatch.setattr("securechat.client.urlopen", fail_urlopen)
    with pytest.raises(ClientValidationError):
        ApiClient(SERVER).lookup_keys("bad/user")


def test_send_envelope_authenticates_sends_and_returns_ack(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    envelope = _envelope()
    connection = FakeWebSocket(
        [
            {"type": "ready", "username": "alice"},
            {
                "type": "ack",
                "id": MESSAGE_ID,
                "status": "delivered",
                "server_id": "server-id-1",
            },
        ]
    )
    calls = _install_ws(monkeypatch, connection)
    server_id = ApiClient("https://example.test:8443/").send_envelope(
        "session-token",
        "bob",
        envelope,
    )
    assert server_id == "server-id-1"
    assert calls == [
        (
            "wss://example.test:8443/ws",
            {"open_timeout": 10.0, "close_timeout": 10.0, "max_size": MAX_RESPONSE_BYTES},
        )
    ]
    assert connection.sent == [
        {"type": "auth", "token": "session-token"},
        {
            "type": "send",
            "to": "bob",
            "id": MESSAGE_ID,
            "envelope": envelope.to_dict(),
        },
    ]
    assert connection.closed is True


@pytest.mark.parametrize(
    ("server_code", "code", "message"),
    [
        (
            "recipient_offline",
            "recipient_offline",
            "recipient is offline; offline delivery is not supported yet",
        ),
        ("unknown_recipient", "unknown_recipient", "recipient is not registered"),
        ("invalid_message", "invalid_message", "server rejected the message envelope"),
        ("too_large", "too_large", "message is too large for the server"),
        ("unauthorized", "invalid_session", "session is invalid or expired"),
        ("something_else", "server_error", "server rejected the message"),
    ],
)
def test_send_envelope_maps_ws_errors(
    monkeypatch: pytest.MonkeyPatch,
    server_code: str,
    code: str,
    message: str,
) -> None:
    connection = FakeWebSocket(
        [
            {"type": "ready", "username": "alice"},
            {"type": "error", "code": server_code},
        ]
    )
    _install_ws(monkeypatch, connection)
    with pytest.raises(ApiError) as exc_info:
        ApiClient(SERVER).send_envelope("session-token", "bob", _envelope())
    assert exc_info.value.code == code
    assert str(exc_info.value) == message
    assert "session-token" not in str(exc_info.value)


def test_send_envelope_rejects_bad_ready_and_bad_ack(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    wrong_user = FakeWebSocket([{"type": "ready", "username": "bob"}])
    _install_ws(monkeypatch, wrong_user)
    with pytest.raises(ApiError) as exc_info:
        ApiClient(SERVER).send_envelope("session-token", "bob", _envelope())
    assert exc_info.value.code == "invalid_response"

    bad_acks = [
        {"type": "ack", "id": "wrong", "status": "delivered", "server_id": "id"},
        {"type": "ack", "id": MESSAGE_ID, "status": "failed", "server_id": "id"},
        {"type": "ack", "id": MESSAGE_ID, "status": "delivered", "server_id": ""},
    ]
    for ack in bad_acks:
        connection = FakeWebSocket(
            [{"type": "ready", "username": "alice"}, ack]
        )
        _install_ws(monkeypatch, connection)
        with pytest.raises(ApiError) as exc_info:
            ApiClient(SERVER).send_envelope("session-token", "bob", _envelope())
        assert exc_info.value.code == "invalid_response"


def test_send_envelope_maps_timeout_and_connection_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_ws(
        monkeypatch,
        FakeWebSocket([{"type": "ready", "username": "alice"}]),
    )
    with pytest.raises(NetworkError) as exc_info:
        ApiClient(SERVER).send_envelope("session-token", "bob", _envelope())
    assert str(exc_info.value) == "connection to server failed or timed out"

    def fail_connect(uri: str, **kwargs: object) -> FakeWebSocket:
        raise OSError("connection refused")

    monkeypatch.setattr("securechat.client.ws_connect", fail_connect)
    with pytest.raises(NetworkError):
        ApiClient(SERVER).send_envelope("session-token", "bob", _envelope())


def test_send_envelope_validates_before_connecting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_connect(uri: str, **kwargs: object) -> FakeWebSocket:
        raise AssertionError("websocket must not be opened")

    monkeypatch.setattr("securechat.client.ws_connect", fail_connect)
    client = ApiClient(SERVER)
    with pytest.raises(ClientValidationError):
        client.send_envelope("bad token", "bob", _envelope())
    with pytest.raises(ClientValidationError):
        client.send_envelope("session-token", "bob", _envelope(recipient="carol"))
    with pytest.raises(ClientValidationError):
        client.send_envelope("session-token", "bob", object())  # type: ignore[arg-type]


def test_receive_envelopes_authenticates_and_streams_envelopes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    envelope = _envelope()
    connection = FakeWebSocket(
        [
            {"type": "ready", "username": "alice"},
            {
                "type": "message",
                "server_id": "server-id-1",
                "from": "alice",
                "received_at": 1765929600,
                "envelope": envelope.to_dict(),
            },
        ]
    )
    calls = _install_ws(monkeypatch, connection)
    stream = ApiClient("https://example.test:8443/").receive_envelopes(
        "session-token",
        expected_username="alice",
    )
    assert next(stream) == envelope.to_dict()
    assert calls == [
        (
            "wss://example.test:8443/ws",
            {"open_timeout": 10.0, "close_timeout": 10.0, "max_size": MAX_RESPONSE_BYTES},
        )
    ]
    assert connection.sent == [{"type": "auth", "token": "session-token"}]
    stream.close()
    assert connection.closed is True


def test_receive_envelopes_maps_handshake_errors_and_bad_frames(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cases = [
        ([{"type": "error", "code": "unauthorized"}], "invalid_session"),
        ([{"type": "ready", "username": "bob"}], "invalid_response"),
        (
            [
                {"type": "ready", "username": "alice"},
                {"type": "error", "code": "recipient_offline"},
            ],
            "recipient_offline",
        ),
        (
            [
                {"type": "ready", "username": "alice"},
                {"type": "ack", "id": MESSAGE_ID, "status": "delivered", "server_id": "id"},
            ],
            "invalid_response",
        ),
    ]
    for incoming, code in cases:
        connection = FakeWebSocket(incoming)
        _install_ws(monkeypatch, connection)
        stream = ApiClient(SERVER).receive_envelopes(
            "session-token",
            expected_username="alice",
        )
        with pytest.raises(ApiError) as exc_info:
            list(stream)
        assert exc_info.value.code == code
        assert "session-token" not in str(exc_info.value)


def test_receive_envelopes_maps_timeout_and_connection_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_ws(monkeypatch, FakeWebSocket([{"type": "ready", "username": "alice"}]))
    stream = ApiClient(SERVER).receive_envelopes(
        "session-token",
        expected_username="alice",
    )
    with pytest.raises(NetworkError):
        list(stream)

    def fail_connect(uri: str, **kwargs: object) -> FakeWebSocket:
        raise OSError("connection refused")

    monkeypatch.setattr("securechat.client.ws_connect", fail_connect)
    stream = ApiClient(SERVER).receive_envelopes(
        "session-token",
        expected_username="alice",
    )
    with pytest.raises(NetworkError):
        list(stream)


def test_receive_envelopes_ends_cleanly_on_normal_close(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class CleanCloseWebSocket(FakeWebSocket):
        def recv(self, timeout: float | None = None) -> str:
            if not self.incoming:
                raise ConnectionClosedOK(None, None)
            return super().recv(timeout)

    envelope = _envelope()
    connection = CleanCloseWebSocket(
        [
            {"type": "ready", "username": "alice"},
            {"type": "message", "envelope": envelope.to_dict()},
        ]
    )
    _install_ws(monkeypatch, connection)
    stream = ApiClient(SERVER).receive_envelopes(
        "session-token",
        expected_username="alice",
    )
    assert list(stream) == [envelope.to_dict()]
    assert connection.closed is True


def test_receive_envelopes_validates_before_connecting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_connect(uri: str, **kwargs: object) -> FakeWebSocket:
        raise AssertionError("websocket must not be opened")

    monkeypatch.setattr("securechat.client.ws_connect", fail_connect)
    client = ApiClient(SERVER)
    with pytest.raises(ClientValidationError):
        client.receive_envelopes("bad token", expected_username="alice")
    with pytest.raises(ClientValidationError):
        client.receive_envelopes("session-token", expected_username="bad/user")



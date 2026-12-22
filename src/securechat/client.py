"""REST client for the relay server's authentication API.

Only usernames, passwords and session tokens cross this layer. Error messages
are fixed, safe strings: server response bodies and request payloads are never
included, so passwords and raw validation echoes cannot leak into CLI output.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Iterator, Mapping
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlparse, urlunparse
from urllib.request import Request, urlopen

from websockets.exceptions import ConnectionClosedOK, WebSocketException
from websockets.sync.client import connect as ws_connect

from securechat.fingerprints import PeerPublicKeys
from securechat.key_exchange import (
    KeyExchangeError,
    peer_keys_from_server,
)
from securechat.protocol.envelope import MessageEnvelope
from securechat.session import Session, SessionValidationError

DEFAULT_TIMEOUT_SECONDS = 10.0
WS_TIMEOUT_SECONDS = 10.0
MAX_RESPONSE_BYTES = 1024 * 1024

SERVER_USERNAME_PATTERN = r"^[a-z0-9_]{3,32}$"
USERNAME_PATTERN = r"^[A-Za-z0-9_.-]{1,64}$"
PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 1024
MAX_LOGIN_USERNAME_LENGTH = 64

_SERVER_USERNAME_RE = re.compile(SERVER_USERNAME_PATTERN)
_USERNAME_RE = re.compile(USERNAME_PATTERN)
_TOKEN_MAX_LENGTH = 4096
_RSA_PEM_MAX_LENGTH = 4096
_ED25519_B64_MAX_LENGTH = 64


class ClientError(ValueError):
    """Base class for client errors with safe, user-facing messages."""


class ClientValidationError(ClientError):
    """Raised when local input fails validation before any network call."""


class NetworkError(ClientError):
    """Raised when the server cannot be reached."""


class ApiError(ClientError):
    """Raised for rejected requests or invalid server responses."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "request_failed",
        status: int | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.status = status


def _normalize_server_url(value: str) -> str:
    if not isinstance(value, str) or not value:
        raise ClientValidationError("server URL must be a non-empty http(s) URL")
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ClientValidationError("server URL must be an http(s) URL")
    if parsed.username is not None or parsed.password is not None:
        raise ClientValidationError("server URL must not contain credentials")
    if parsed.query or parsed.fragment:
        raise ClientValidationError("server URL must not contain a query or fragment")
    return value.rstrip("/")


def validate_register_username(username: str) -> str:
    """Validate a username against the server's registration rule."""
    if not isinstance(username, str) or _SERVER_USERNAME_RE.fullmatch(username) is None:
        raise ClientValidationError(
            "username must match ^[a-z0-9_]{3,32}$ for server registration"
        )
    return username


def _validate_login_username(username: object) -> str:
    if (
        not isinstance(username, str)
        or not username
        or len(username) > MAX_LOGIN_USERNAME_LENGTH
    ):
        raise ClientValidationError("username must be 1-64 characters")
    return username


def _validate_register_password(password: object) -> str:
    if (
        not isinstance(password, str)
        or not PASSWORD_MIN_LENGTH <= len(password) <= PASSWORD_MAX_LENGTH
    ):
        raise ClientValidationError(
            f"server password must be {PASSWORD_MIN_LENGTH}-{PASSWORD_MAX_LENGTH} characters"
        )
    return password


def _validate_login_password(password: object) -> str:
    if (
        not isinstance(password, str)
        or not password
        or len(password) > PASSWORD_MAX_LENGTH
    ):
        raise ClientValidationError(
            f"server password must be 1-{PASSWORD_MAX_LENGTH} characters"
        )
    return password


def _valid_token(value: object) -> bool:
    return (
        isinstance(value, str)
        and bool(value)
        and len(value) <= _TOKEN_MAX_LENGTH
        and not any(character.isspace() for character in value)
    )


def _validate_peer_username(username: object) -> str:
    if not isinstance(username, str) or _USERNAME_RE.fullmatch(username) is None:
        raise ClientValidationError("username must match [A-Za-z0-9_.-]{1,64}")
    return username


def _websocket_url(server_url: str) -> str:
    parsed = urlparse(server_url)
    scheme = "wss" if parsed.scheme == "https" else "ws"
    path = parsed.path.rstrip("/") + "/ws"
    return urlunparse((scheme, parsed.netloc, path, "", "", ""))


def _parse_ws_frame(raw: object) -> Mapping[str, object]:
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise ApiError("invalid response from server", code="invalid_response") from None
    if not isinstance(raw, str):
        raise ApiError("invalid response from server", code="invalid_response")
    try:
        frame = json.loads(raw)
    except json.JSONDecodeError:
        raise ApiError("invalid response from server", code="invalid_response") from None
    if not isinstance(frame, Mapping):
        raise ApiError("invalid response from server", code="invalid_response")
    return frame


def _send_ws_frame(connection: object, frame: Mapping[str, object]) -> None:
    payload = json.dumps(frame, separators=(",", ":"), ensure_ascii=False)
    connection.send(payload)  # type: ignore[attr-defined]


def _receive_ws_frame(
    connection: object,
    deadline: float | None,
) -> Mapping[str, object]:
    if deadline is None:
        raw = connection.recv()  # type: ignore[attr-defined]
    else:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise NetworkError("timed out waiting for server")
        raw = connection.recv(timeout=remaining)  # type: ignore[attr-defined]
    return _parse_ws_frame(raw)


def _ws_error(frame: Mapping[str, object]) -> ApiError:
    server_code = frame.get("code")
    mapping = {
        "unauthorized": ("invalid_session", "session is invalid or expired"),
        "recipient_offline": (
            "recipient_offline",
            "recipient is offline; offline delivery is not supported yet",
        ),
        "unknown_recipient": ("unknown_recipient", "recipient is not registered"),
        "invalid_message": ("invalid_message", "server rejected the message envelope"),
        "too_large": ("too_large", "message is too large for the server"),
    }
    if isinstance(server_code, str) and server_code in mapping:
        code, message = mapping[server_code]
        return ApiError(message, code=code)
    return ApiError("server rejected the message", code="server_error")


def _authenticate_ws(
    connection: object,
    token: str,
    expected_username: str,
    deadline: float,
) -> None:
    _send_ws_frame(connection, {"type": "auth", "token": token})
    while True:
        frame = _receive_ws_frame(connection, deadline)
        kind = frame.get("type")
        if kind == "ready":
            if frame.get("username") != expected_username:
                raise ApiError(
                    "server authenticated a different username",
                    code="invalid_response",
                )
            return
        if kind == "error":
            raise _ws_error(frame)


class ApiClient:
    """Minimal JSON-over-HTTP client for the relay server."""

    def __init__(self, server_url: str, *, timeout: float = DEFAULT_TIMEOUT_SECONDS) -> None:
        self.server_url = _normalize_server_url(server_url)
        self.timeout = timeout

    def register(self, username: str, password: str) -> str:
        """Create an account and return the server-confirmed username."""
        validated_username = validate_register_username(username)
        validated_password = _validate_register_password(password)
        status, body = self._request_json(
            "POST",
            "/register",
            payload={"username": validated_username, "password": validated_password},
            error_map={
                409: ("username_taken", "username already taken"),
                422: (
                    "invalid_request",
                    "server rejected registration details",
                ),
                429: ("rate_limited", "too many attempts; try again later"),
            },
        )
        if status != 201:
            raise ApiError("unexpected response from server", code="invalid_response")
        if not isinstance(body, Mapping) or body.get("username") != validated_username:
            raise ApiError("invalid registration response from server", code="invalid_response")
        return validated_username

    def login(self, username: str, password: str) -> Session:
        """Authenticate and return the issued session with validated metadata."""
        validated_username = _validate_login_username(username)
        validated_password = _validate_login_password(password)
        status, body = self._request_json(
            "POST",
            "/login",
            payload={"username": validated_username, "password": validated_password},
            error_map={
                401: ("invalid_credentials", "invalid username or password"),
                422: ("invalid_request", "server rejected login request"),
                423: ("account_locked", "account is locked"),
                429: ("rate_limited", "too many attempts; try again later"),
            },
        )
        if status != 200 or not isinstance(body, Mapping):
            raise ApiError("invalid login response from server", code="invalid_response")
        token = body.get("token")
        token_type = body.get("token_type")
        expires_at = body.get("expires_at")
        if (
            not _valid_token(token)
            or not isinstance(token_type, str)
            or token_type.lower() != "bearer"
            or isinstance(expires_at, bool)
            or not isinstance(expires_at, int)
            or expires_at <= 0
        ):
            raise ApiError("invalid login response from server", code="invalid_response")
        try:
            return Session(
                server=self.server_url,
                username=validated_username,
                token=token,
                expires_at=expires_at,
            )
        except SessionValidationError:
            raise ApiError("invalid login response from server", code="invalid_response") from None

    def me(self, token: str) -> str:
        """Return the username authenticated by the bearer token."""
        if not _valid_token(token):
            raise ClientValidationError("session token is invalid")
        status, body = self._request_json(
            "GET",
            "/me",
            token=token,
            error_map={401: ("invalid_session", "session is invalid or expired")},
        )
        if status != 200 or not isinstance(body, Mapping):
            raise ApiError("invalid session response from server", code="invalid_response")
        username = body.get("username")
        if not isinstance(username, str) or not username:
            raise ApiError("invalid session response from server", code="invalid_response")
        return username

    def publish_keys(
        self,
        token: str,
        *,
        rsa_public_pem: str,
        ed25519_public_b64: str,
    ) -> str:
        """Publish the authenticated user's public keys and return the username."""
        if not _valid_token(token):
            raise ClientValidationError("session token is invalid")
        if (
            not isinstance(rsa_public_pem, str)
            or not rsa_public_pem
            or len(rsa_public_pem) > _RSA_PEM_MAX_LENGTH
        ):
            raise ClientValidationError("RSA public key PEM is invalid")
        if (
            not isinstance(ed25519_public_b64, str)
            or not ed25519_public_b64
            or len(ed25519_public_b64) > _ED25519_B64_MAX_LENGTH
        ):
            raise ClientValidationError("Ed25519 public key is invalid")
        status, body = self._request_json(
            "PUT",
            "/keys",
            payload={
                "rsa_public_pem": rsa_public_pem,
                "ed25519_public_b64": ed25519_public_b64,
            },
            token=token,
            error_map={
                401: ("invalid_session", "session is invalid or expired"),
                422: ("invalid_request", "server rejected public keys"),
                429: ("rate_limited", "too many attempts; try again later"),
            },
        )
        if status != 200 or not isinstance(body, Mapping):
            raise ApiError("invalid key publication response from server", code="invalid_response")
        if body.get("status") != "published" or not isinstance(body.get("username"), str):
            raise ApiError("invalid key publication response from server", code="invalid_response")
        return body["username"]

    def lookup_keys(self, username: str) -> PeerPublicKeys:
        """Fetch and validate a recipient's published public keys."""
        validated_username = _validate_peer_username(username)
        status, body = self._request_json(
            "GET",
            f"/keys/{quote(validated_username, safe='')}",
            error_map={404: ("unknown_key", "no published keys for this user")},
        )
        if status != 200 or not isinstance(body, Mapping):
            raise ApiError("invalid key lookup response from server", code="invalid_response")
        try:
            return peer_keys_from_server(validated_username, body)
        except KeyExchangeError:
            raise ApiError(
                "invalid key lookup response from server",
                code="invalid_response",
            ) from None

    def send_envelope(
        self,
        token: str,
        recipient: str,
        envelope: MessageEnvelope,
        *,
        timeout: float = WS_TIMEOUT_SECONDS,
    ) -> str:
        """Relay an opaque signed envelope over ``/ws`` and return the server id."""
        if not _valid_token(token):
            raise ClientValidationError("session token is invalid")
        validated_recipient = _validate_peer_username(recipient)
        if not isinstance(envelope, MessageEnvelope):
            raise ClientValidationError("envelope must be a MessageEnvelope")
        if envelope.recipient_id != validated_recipient:
            raise ClientValidationError("envelope recipient does not match")
        if timeout <= 0:
            raise ClientValidationError("timeout must be positive")
        deadline = time.monotonic() + timeout
        try:
            with ws_connect(
                _websocket_url(self.server_url),
                open_timeout=timeout,
                close_timeout=timeout,
                max_size=MAX_RESPONSE_BYTES,
            ) as connection:
                _authenticate_ws(connection, token, envelope.sender_id, deadline)
                _send_ws_frame(
                    connection,
                    {
                        "type": "send",
                        "to": validated_recipient,
                        "id": envelope.message_id,
                        "envelope": envelope.to_dict(),
                    },
                )
                while True:
                    frame = _receive_ws_frame(connection, deadline)
                    kind = frame.get("type")
                    if kind == "ack":
                        server_id = frame.get("server_id")
                        if (
                            frame.get("id") != envelope.message_id
                            or frame.get("status") != "delivered"
                            or not isinstance(server_id, str)
                            or not server_id
                        ):
                            raise ApiError(
                                "invalid acknowledgement from server",
                                code="invalid_response",
                            )
                        return server_id
                    if kind == "error":
                        raise _ws_error(frame)
        except (WebSocketException, TimeoutError, OSError):
            raise NetworkError("connection to server failed or timed out") from None

    def receive_envelopes(
        self,
        token: str,
        *,
        expected_username: str,
    ) -> Iterator[object]:
        """Yield raw envelope objects from the live authenticated relay stream."""
        if not _valid_token(token):
            raise ClientValidationError("session token is invalid")
        validated_username = _validate_peer_username(expected_username)
        return self._receive_envelopes(token, validated_username)

    def _receive_envelopes(
        self,
        token: str,
        expected_username: str,
    ) -> Iterator[object]:
        deadline = time.monotonic() + WS_TIMEOUT_SECONDS
        try:
            with ws_connect(
                _websocket_url(self.server_url),
                open_timeout=WS_TIMEOUT_SECONDS,
                close_timeout=WS_TIMEOUT_SECONDS,
                max_size=MAX_RESPONSE_BYTES,
            ) as connection:
                _authenticate_ws(connection, token, expected_username, deadline)
                while True:
                    frame = _receive_ws_frame(connection, None)
                    kind = frame.get("type")
                    if kind == "message":
                        yield frame.get("envelope")
                    elif kind == "error":
                        raise _ws_error(frame)
                    else:
                        raise ApiError(
                            "invalid response from server",
                            code="invalid_response",
                        )
        except ConnectionClosedOK:
            return
        except (WebSocketException, TimeoutError, OSError):
            raise NetworkError("connection to server failed or timed out") from None

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        payload: Mapping[str, object] | None = None,
        token: str | None = None,
        error_map: Mapping[int, tuple[str, str]] | None = None,
    ) -> tuple[int, object]:
        data = None
        if payload is not None:
            try:
                data = json.dumps(
                    payload,
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                ).encode("utf-8")
            except (TypeError, ValueError):
                raise ClientValidationError("request is not JSON serializable") from None
        headers = {"Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        request = Request(
            f"{self.server_url}{path}",
            data=data,
            headers=headers,
            method=method,
        )
        try:
            with urlopen(request, timeout=self.timeout) as response:
                status = response.status
                raw = response.read(MAX_RESPONSE_BYTES + 1)
        except HTTPError as exc:
            status = exc.code
            exc.close()
            code, message = self._error_for_status(status, error_map)
            raise ApiError(message, code=code, status=status) from None
        except (URLError, TimeoutError, OSError):
            raise NetworkError("could not reach server") from None
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ApiError("server response is too large", code="invalid_response")
        try:
            body = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ApiError("invalid JSON response from server", code="invalid_response") from None
        return status, body

    @staticmethod
    def _error_for_status(
        status: int,
        error_map: Mapping[int, tuple[str, str]] | None,
    ) -> tuple[str, str]:
        if error_map is not None and status in error_map:
            return error_map[status]
        if status >= 500:
            return "server_error", f"server error (HTTP {status})"
        return "request_failed", f"request failed (HTTP {status})"


__all__ = [
    "ApiClient",
    "ApiError",
    "ClientError",
    "ClientValidationError",
    "DEFAULT_TIMEOUT_SECONDS",
    "MAX_LOGIN_USERNAME_LENGTH",
    "MAX_RESPONSE_BYTES",
    "NetworkError",
    "PASSWORD_MAX_LENGTH",
    "PASSWORD_MIN_LENGTH",
    "SERVER_USERNAME_PATTERN",
    "USERNAME_PATTERN",
    "WS_TIMEOUT_SECONDS",
    "validate_register_username",
]

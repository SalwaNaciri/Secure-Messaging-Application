"""REST client for the relay server's authentication API.

Only usernames, passwords and session tokens cross this layer. Error messages
are fixed, safe strings: server response bodies and request payloads are never
included, so passwords and raw validation echoes cannot leak into CLI output.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from securechat.session import Session, SessionValidationError

DEFAULT_TIMEOUT_SECONDS = 10.0
MAX_RESPONSE_BYTES = 1024 * 1024

SERVER_USERNAME_PATTERN = r"^[a-z0-9_]{3,32}$"
PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 1024
MAX_LOGIN_USERNAME_LENGTH = 64

_SERVER_USERNAME_RE = re.compile(SERVER_USERNAME_PATTERN)
_TOKEN_MAX_LENGTH = 4096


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
    "validate_register_username",
]

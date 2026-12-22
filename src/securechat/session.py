"""Persistent bearer-session storage for the CLI client.

Sessions are keyed by server URL and username. The session token is treated as
a secret: it is never included in representations or error messages, and the
store is written atomically.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from securechat.keystore import DEFAULT_KEYSTORE_DIRNAME

SESSION_SCHEMA_VERSION = 1
DEFAULT_SESSION_FILENAME = "sessions.json"
MAX_SESSION_STORE_BYTES = 1024 * 1024
MAX_TOKEN_LENGTH = 4096

_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


class SessionError(ValueError):
    """Base class for session-store errors that never contain token values."""


class SessionValidationError(SessionError):
    """Raised when session data or persisted JSON is invalid."""


def default_session_path(home: Path | None = None) -> Path:
    """Return the default per-user session-store path."""
    base = Path.home() if home is None else Path(home)
    return base / DEFAULT_KEYSTORE_DIRNAME / DEFAULT_SESSION_FILENAME


def _validate_server(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise SessionValidationError("server must be a non-empty URL")
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise SessionValidationError("server must be an http(s) URL")
    if parsed.username is not None or parsed.password is not None:
        raise SessionValidationError("server URL must not contain credentials")
    if parsed.query or parsed.fragment:
        raise SessionValidationError("server URL must not contain a query or fragment")
    return value.rstrip("/")


def _validate_username(value: object) -> str:
    if not isinstance(value, str) or _USERNAME_RE.fullmatch(value) is None:
        raise SessionValidationError("username must match [A-Za-z0-9_.-]{1,64}")
    return value


def _validate_token(value: object) -> str:
    if not isinstance(value, str) or not value or len(value) > MAX_TOKEN_LENGTH:
        raise SessionValidationError("token must be a non-empty string")
    if any(character.isspace() for character in value):
        raise SessionValidationError("token must not contain whitespace")
    return value


def _validate_expiry(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise SessionValidationError("expires_at must be a positive integer")
    return value


@dataclass(frozen=True, slots=True)
class Session:
    """One server session; the token is hidden from repr output."""

    server: str
    username: str
    token: str = field(repr=False)
    expires_at: int

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        _validate_server(self.server)
        _validate_username(self.username)
        _validate_token(self.token)
        _validate_expiry(self.expires_at)

    def is_expired(self, now: int | None = None) -> bool:
        current = int(time.time()) if now is None else now
        return self.expires_at <= current

    def to_dict(self) -> dict[str, object]:
        return {
            "server": self.server,
            "username": self.username,
            "token": self.token,
            "expires_at": self.expires_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> Session:
        expected = ("server", "username", "token", "expires_at")
        if not isinstance(data, Mapping) or set(data.keys()) != set(expected):
            raise SessionValidationError(
                "session must have exactly server, username, token, expires_at"
            )
        return cls(
            server=data["server"],  # type: ignore[arg-type]
            username=data["username"],  # type: ignore[arg-type]
            token=data["token"],  # type: ignore[arg-type]
            expires_at=data["expires_at"],  # type: ignore[arg-type]
        )


def _canonical_json(value: Any) -> str:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise SessionValidationError("session store is not canonical-JSON serializable") from exc


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise SessionValidationError(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> object:
    raise SessionValidationError(f"invalid JSON constant: {value}")


class SessionStore:
    """In-memory sessions keyed by ``(server, username)``."""

    def __init__(self, sessions: list[Session] | None = None) -> None:
        self._sessions: dict[tuple[str, str], Session] = {}
        if sessions is not None:
            for session in sessions:
                if not isinstance(session, Session):
                    raise SessionValidationError("sessions must contain Session values")
                key = (session.server, session.username)
                if key in self._sessions:
                    raise SessionValidationError(
                        f"duplicate session for {session.username} on {session.server}"
                    )
                self._sessions[key] = session

    def __len__(self) -> int:
        return len(self._sessions)

    def get(self, server: str, username: str) -> Session | None:
        """Return a stored session, or None if absent."""
        normalized = _validate_server(server)
        return self._sessions.get((normalized, _validate_username(username)))

    def get_valid(
        self,
        server: str,
        username: str,
        *,
        now: int | None = None,
    ) -> Session | None:
        """Return a stored session only if it has not expired."""
        session = self.get(server, username)
        if session is None or session.is_expired(now):
            return None
        return session

    def put(self, session: Session) -> None:
        """Insert or replace a session."""
        if not isinstance(session, Session):
            raise SessionValidationError("session must be a Session")
        self._sessions[(session.server, session.username)] = session

    def remove(self, server: str, username: str) -> Session | None:
        """Remove and return a session, if present."""
        normalized = _validate_server(server)
        return self._sessions.pop((normalized, _validate_username(username)), None)

    def to_dict(self) -> dict[str, object]:
        ordered = sorted(self._sessions.values(), key=lambda item: (item.server, item.username))
        return {
            "schema_version": SESSION_SCHEMA_VERSION,
            "sessions": [session.to_dict() for session in ordered],
        }

    def to_json(self) -> str:
        return _canonical_json(self.to_dict())

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> SessionStore:
        if not isinstance(data, Mapping):
            raise SessionValidationError("session store must be a JSON object")
        if set(data.keys()) != {"schema_version", "sessions"}:
            raise SessionValidationError(
                "session store must have exactly schema_version and sessions"
            )
        version = data["schema_version"]
        if isinstance(version, bool) or not isinstance(version, int):
            raise SessionValidationError("schema_version must be an integer")
        if version != SESSION_SCHEMA_VERSION:
            raise SessionValidationError(f"schema_version must be {SESSION_SCHEMA_VERSION}")
        raw_sessions = data["sessions"]
        if not isinstance(raw_sessions, list):
            raise SessionValidationError("sessions must be a JSON array")
        sessions: list[Session] = []
        for raw_session in raw_sessions:
            if not isinstance(raw_session, Mapping):
                raise SessionValidationError("each session must be a JSON object")
            sessions.append(Session.from_dict(raw_session))
        return cls(sessions)

    @classmethod
    def from_json(cls, raw: str | bytes) -> SessionStore:
        if isinstance(raw, bytes):
            try:
                raw = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise SessionValidationError("session store is not valid UTF-8") from exc
        if not isinstance(raw, str):
            raise SessionValidationError("session store JSON must be str or bytes")
        try:
            parsed = json.loads(
                raw,
                object_pairs_hook=_reject_duplicate_keys,
                parse_constant=_reject_json_constant,
            )
        except json.JSONDecodeError as exc:
            raise SessionValidationError("session store is not valid JSON") from exc
        if not isinstance(parsed, Mapping):
            raise SessionValidationError("session store must be a JSON object")
        return cls.from_dict(parsed)

    @classmethod
    def load(cls, path: Path | str) -> SessionStore:
        """Load a strict session store; a missing file is treated as empty."""
        source = Path(path).expanduser()
        try:
            data = source.read_bytes()
        except FileNotFoundError:
            return cls()
        if len(data) > MAX_SESSION_STORE_BYTES:
            raise SessionValidationError("session store file exceeds maximum size")
        return cls.from_json(data)

    def save(self, path: Path | str) -> Path:
        """Atomically write the canonical session-store JSON to disk."""
        target = Path(path).expanduser()
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = self.to_json()
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{target.name}.",
            suffix=".tmp",
            dir=target.parent,
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, target)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise
        return target


__all__ = [
    "DEFAULT_SESSION_FILENAME",
    "MAX_SESSION_STORE_BYTES",
    "MAX_TOKEN_LENGTH",
    "SESSION_SCHEMA_VERSION",
    "Session",
    "SessionError",
    "SessionStore",
    "SessionValidationError",
    "default_session_path",
]

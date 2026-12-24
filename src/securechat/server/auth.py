"""Registration, login and session authentication.

Endpoints:

- ``POST /register`` ``{username, password}`` → 201 ``{username}``; 409 if taken.
- ``POST /login`` ``{username, password}`` → 200 ``{token, token_type, expires_at}``;
  401 with the same generic message for an unknown user, a wrong password or a
  locked account.
- ``GET /me`` (``Authorization: Bearer <token>``) → ``{username}``.

Login lockout is implemented in #35; logout/revocation in #34.
"""

import sqlite3
import time
from dataclasses import dataclass
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from securechat.server.security import PasswordService, hash_token, new_session_token

USERNAME_PATTERN = r"^[a-z0-9_]{3,32}$"
PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 1024
INVALID_CREDENTIALS = "invalid username or password"

router = APIRouter()
bearer = HTTPBearer(auto_error=False)


class Credentials(BaseModel):
    username: str = Field(pattern=USERNAME_PATTERN)
    password: str = Field(min_length=PASSWORD_MIN_LENGTH, max_length=PASSWORD_MAX_LENGTH)


class LoginRequest(BaseModel):
    # No pattern or length rules here: a malformed login is simply wrong
    # credentials, and must not reveal which rule failed.
    username: str = Field(max_length=64)
    password: str = Field(max_length=PASSWORD_MAX_LENGTH)


@dataclass(frozen=True)
class User:
    id: int
    username: str


def _db(request: Request) -> sqlite3.Connection:
    return request.app.state.db


def _passwords(request: Request) -> PasswordService:
    return request.app.state.passwords


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(body: Credentials, request: Request) -> dict:
    password_hash = _passwords(request).hash(body.password)
    try:
        _db(request).execute(
            "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
            (body.username, password_hash, int(time.time())),
        )
    except sqlite3.IntegrityError:
        raise HTTPException(status.HTTP_409_CONFLICT, "username already taken") from None
    return {"username": body.username}


@router.post("/login")
def login(body: LoginRequest, request: Request) -> dict:
    db = _db(request)
    settings = request.app.state.settings
    now = int(settings.clock())
    row = db.execute(
        "SELECT id, password_hash, failed_attempts, locked_until FROM users WHERE username = ?",
        (body.username,),
    ).fetchone()
    passwords = _passwords(request)
    verified = passwords.verify(row["password_hash"] if row else None, body.password)
    if row is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, INVALID_CREDENTIALS)

    locked_until = row["locked_until"]
    if locked_until is not None and locked_until > now:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, INVALID_CREDENTIALS)

    if not verified:
        expired_lock = locked_until is not None
        attempts = (0 if expired_lock else row["failed_attempts"]) + 1
        new_locked_until = (
            now + settings.login_lockout_seconds
            if attempts >= settings.login_max_failures
            else None
        )
        db.execute(
            "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
            (attempts, new_locked_until, row["id"]),
        )
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, INVALID_CREDENTIALS)

    db.execute(
        "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
        (row["id"],),
    )
    if passwords.needs_rehash(row["password_hash"]):
        db.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (passwords.hash(body.password), row["id"]),
        )

    token, token_hash = new_session_token()
    expires_at = now + settings.session_ttl_seconds
    db.execute(
        "INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
        (token_hash, row["id"], now, expires_at),
    )
    return {"token": token, "token_type": "bearer", "expires_at": expires_at}


def user_for_token(
    db: sqlite3.Connection,
    token: str | None,
    *,
    now: int | None = None,
) -> User | None:
    """Return the user of a valid session, or None if missing, expired or revoked."""
    if not token:
        return None
    current = int(time.time()) if now is None else now
    row = db.execute(
        "SELECT u.id, u.username FROM sessions s JOIN users u ON u.id = s.user_id "
        "WHERE s.token_hash = ? AND s.revoked_at IS NULL AND s.expires_at > ?",
        (hash_token(token), current),
    ).fetchone()
    return User(row["id"], row["username"]) if row else None


def current_user(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> User:
    user = user_for_token(
        _db(request),
        credentials.credentials if credentials else None,
        now=int(request.app.state.settings.clock()),
    )
    if user is None:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "invalid or expired session",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


CurrentUser = Annotated[User, Depends(current_user)]


@router.get("/me")
def me(user: CurrentUser) -> dict:
    return {"username": user.username}

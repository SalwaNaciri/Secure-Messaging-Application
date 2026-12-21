"""Password hashing (Argon2id) and session tokens.

- Passwords are hashed with Argon2id (argon2-cffi). Each hash embeds its own
  random 16-byte salt and its parameters, so two users with the same password
  get different hashes.
- Session tokens are 256-bit random values from ``secrets``. Only their SHA-256
  hash is stored, so a leaked database does not reveal usable tokens.
"""

import hashlib
import secrets
from dataclasses import dataclass

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

TOKEN_BYTES = 32


@dataclass(frozen=True)
class Argon2Params:
    """Argon2id cost parameters (argon2-cffi defaults, RFC 9106 low-memory profile)."""

    time_cost: int = 3
    memory_cost_kib: int = 64 * 1024
    parallelism: int = 4
    salt_len: int = 16
    hash_len: int = 32


class PasswordService:
    def __init__(self, params: Argon2Params | None = None) -> None:
        params = params or Argon2Params()
        self._hasher = PasswordHasher(
            time_cost=params.time_cost,
            memory_cost=params.memory_cost_kib,
            parallelism=params.parallelism,
            hash_len=params.hash_len,
            salt_len=params.salt_len,
            type=Type.ID,
        )
        # Hash of a random password, verified when the username does not exist
        # so that unknown users and wrong passwords take the same time.
        self._dummy_hash = self._hasher.hash(secrets.token_urlsafe(16))

    def hash(self, password: str) -> str:
        return self._hasher.hash(password)

    def verify(self, password_hash: str | None, password: str) -> bool:
        """Constant-shape check: always runs one Argon2id verification."""
        try:
            return self._hasher.verify(password_hash or self._dummy_hash, password) and (
                password_hash is not None
            )
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False

    def needs_rehash(self, password_hash: str) -> bool:
        return self._hasher.check_needs_rehash(password_hash)


def new_session_token() -> tuple[str, str]:
    """Return (token given to the client, SHA-256 hex digest stored by the server)."""
    token = secrets.token_urlsafe(TOKEN_BYTES)
    return token, hash_token(token)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()

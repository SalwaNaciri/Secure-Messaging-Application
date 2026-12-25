"""Server settings, read from environment variables (see .env.example)."""

import os
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from securechat.server.security import Argon2Params


@dataclass(frozen=True)
class Settings:
    db_path: str = "./var/securechat.db"
    session_ttl_seconds: int = 3600
    max_envelope_bytes: int = 64 * 1024
    login_max_failures: int = 5
    login_lockout_seconds: int = 15 * 60
    argon2: Argon2Params = field(default_factory=Argon2Params)
    clock: Callable[[], float] = field(default=time.time, repr=False, compare=False)

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            db_path=os.getenv("SECURECHAT_DB_PATH", cls.db_path),
            session_ttl_seconds=int(
                os.getenv("SECURECHAT_SESSION_TTL_SECONDS", cls.session_ttl_seconds)
            ),
            login_max_failures=int(
                os.getenv("SECURECHAT_LOGIN_MAX_FAILURES", cls.login_max_failures)
            ),
            login_lockout_seconds=int(
                os.getenv("SECURECHAT_LOGIN_LOCKOUT_SECONDS", cls.login_lockout_seconds)
            ),
        )

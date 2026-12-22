"""Server settings, read from environment variables (see .env.example)."""

import os
from dataclasses import dataclass, field

from securechat.server.security import Argon2Params


@dataclass(frozen=True)
class Settings:
    db_path: str = "./var/securechat.db"
    session_ttl_seconds: int = 3600
    max_envelope_bytes: int = 64 * 1024
    argon2: Argon2Params = field(default_factory=Argon2Params)

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            db_path=os.getenv("SECURECHAT_DB_PATH", cls.db_path),
            session_ttl_seconds=int(
                os.getenv("SECURECHAT_SESSION_TTL_SECONDS", cls.session_ttl_seconds)
            ),
        )

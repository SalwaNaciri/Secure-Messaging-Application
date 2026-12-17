"""SQLite storage for the relay server.

Tables:

- ``users``: account name and Argon2id password hash (never the password),
  plus counters reserved for rate limiting and lockout (#35).
- ``public_keys``: each user's published RSA-3072 encryption key and Ed25519
  signing key. The server is not trusted for this binding: clients verify
  fingerprints themselves (trust on first use).
- ``sessions``: SHA-256 hashes of session tokens, never the raw tokens, with
  expiry and revocation times.
- ``message_queue``: ciphertext envelopes waiting for delivery (#39). The
  ``envelope`` column holds the opaque JSON produced by the sender's client
  (wrapped key, nonce, ciphertext, signature, header). There is deliberately no
  column for plaintext.

Times are stored as integer Unix timestamps (UTC seconds).
"""

import sqlite3
from pathlib import Path

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id               INTEGER PRIMARY KEY,
    username         TEXT    NOT NULL UNIQUE,
    password_hash    TEXT    NOT NULL,
    created_at       INTEGER NOT NULL,
    failed_attempts  INTEGER NOT NULL DEFAULT 0,
    locked_until     INTEGER
);

CREATE TABLE IF NOT EXISTS public_keys (
    user_id             INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    rsa_public_pem      TEXT    NOT NULL,
    ed25519_public_b64  TEXT    NOT NULL,
    updated_at          INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash  TEXT    PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    revoked_at  INTEGER
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS message_queue (
    id            INTEGER PRIMARY KEY,
    sender_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    recipient_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    envelope      TEXT    NOT NULL,
    created_at    INTEGER NOT NULL,
    delivered_at  INTEGER
);
CREATE INDEX IF NOT EXISTS idx_queue_pending ON message_queue(recipient_id, delivered_at);
"""


def connect(db_path: str | Path) -> sqlite3.Connection:
    """Open the database, create parent folders and enable foreign keys.

    ``":memory:"`` opens a private in-memory database (used by the tests).
    """
    if str(db_path) != ":memory:":
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), check_same_thread=False, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    if str(db_path) != ":memory:":
        conn.execute("PRAGMA journal_mode = WAL")
    return conn


def init_schema(conn: sqlite3.Connection) -> None:
    """Create the tables if they do not exist and record the schema version."""
    conn.executescript(SCHEMA)
    conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")


def schema_version(conn: sqlite3.Connection) -> int:
    return conn.execute("PRAGMA user_version").fetchone()[0]

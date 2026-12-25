import sqlite3

import pytest
from fastapi.testclient import TestClient

from securechat.server.app import create_app
from securechat.server.config import Settings
from securechat.server.db import SCHEMA_VERSION, connect, init_schema, schema_version


@pytest.fixture
def conn():
    conn = connect(":memory:")
    init_schema(conn)
    yield conn
    conn.close()


def columns(conn, table):
    return {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}


def test_schema_has_expected_tables(conn):
    tables = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"users", "public_keys", "sessions", "message_queue"} <= tables
    assert schema_version(conn) == SCHEMA_VERSION


def test_init_schema_is_idempotent(conn):
    init_schema(conn)
    assert schema_version(conn) == SCHEMA_VERSION


def test_no_plaintext_columns(conn):
    forbidden = {"plaintext", "body", "content", "text", "message", "password", "token"}
    for table in ("users", "public_keys", "sessions", "message_queue"):
        assert not columns(conn, table) & forbidden, table
    assert "password_hash" in columns(conn, "users")
    assert "token_hash" in columns(conn, "sessions")
    assert "envelope" in columns(conn, "message_queue")


def test_usernames_are_unique(conn):
    conn.execute("INSERT INTO users (username, password_hash, created_at) VALUES ('alice', 'h', 0)")
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO users (username, password_hash, created_at) VALUES ('alice', 'h', 0)"
        )


def test_foreign_keys_are_enforced(conn):
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO sessions (token_hash, user_id, created_at, expires_at) "
            "VALUES ('x', 99, 0, 1)"
        )


def test_connect_creates_database_file(tmp_path):
    path = tmp_path / "var" / "test.db"
    conn = connect(path)
    init_schema(conn)
    conn.close()
    assert path.exists()


def test_server_starts_and_reports_health(tmp_path):
    app = create_app(Settings(db_path=str(tmp_path / "server.db")))
    with TestClient(app) as client:
        response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert response.json()["schema_version"] == SCHEMA_VERSION


def test_settings_lockout_defaults():
    settings = Settings()
    assert settings.login_max_failures == 5
    assert settings.login_lockout_seconds == 15 * 60


def test_settings_from_env(monkeypatch):
    monkeypatch.setenv("SECURECHAT_DB_PATH", "/tmp/x.db")
    monkeypatch.setenv("SECURECHAT_SESSION_TTL_SECONDS", "120")
    monkeypatch.setenv("SECURECHAT_LOGIN_MAX_FAILURES", "7")
    monkeypatch.setenv("SECURECHAT_LOGIN_LOCKOUT_SECONDS", "60")
    settings = Settings.from_env()
    assert settings.db_path == "/tmp/x.db"
    assert settings.session_ttl_seconds == 120
    assert settings.login_max_failures == 7
    assert settings.login_lockout_seconds == 60

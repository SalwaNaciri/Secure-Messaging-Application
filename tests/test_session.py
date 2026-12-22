"""Tests for persistent client session storage."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from securechat.session import (
    SESSION_SCHEMA_VERSION,
    Session,
    SessionStore,
    SessionValidationError,
)


def _session(
    *,
    server: str = "http://127.0.0.1:8443",
    username: str = "alice",
    token: str = "session-token-alice",
    expires_at: int = 2_000_000_000,
) -> Session:
    return Session(server=server, username=username, token=token, expires_at=expires_at)


def test_session_hides_token_from_repr_and_checks_expiry() -> None:
    session = _session(expires_at=100)
    assert session.token not in repr(session)
    assert session.is_expired(now=99) is False
    assert session.is_expired(now=100) is True
    assert session.is_expired(now=101) is True


def test_missing_session_store_is_empty(tmp_path: Path) -> None:
    store = SessionStore.load(tmp_path / "missing.json")
    assert len(store) == 0


def test_session_store_roundtrip_and_lookup(tmp_path: Path) -> None:
    alice = _session()
    bob = _session(username="bob", token="session-token-bob", server="https://example.test")
    store = SessionStore([alice, bob])
    assert store.get("http://127.0.0.1:8443/", "alice") == alice
    assert store.get("https://example.test", "bob") == bob
    assert store.get_valid("http://127.0.0.1:8443", "alice", now=1_999_999_999) == alice
    assert store.get_valid("http://127.0.0.1:8443", "alice", now=2_000_000_000) is None

    path = tmp_path / "nested" / "sessions.json"
    store.save(path)
    loaded = SessionStore.load(path)
    assert loaded.get("http://127.0.0.1:8443", "alice") == alice
    assert loaded.get("https://example.test", "bob") == bob
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["schema_version"] == SESSION_SCHEMA_VERSION
    assert len(payload["sessions"]) == 2


def test_session_store_replaces_existing_session() -> None:
    store = SessionStore([_session(token="old-token")])
    replacement = _session(token="new-token", expires_at=2_000_000_100)
    store.put(replacement)
    assert len(store) == 1
    assert store.get("http://127.0.0.1:8443", "alice") == replacement


def test_session_store_remove() -> None:
    session = _session()
    store = SessionStore([session])
    assert store.remove("http://127.0.0.1:8443", "alice") == session
    assert store.get("http://127.0.0.1:8443", "alice") is None
    assert store.remove("http://127.0.0.1:8443", "alice") is None


@pytest.mark.parametrize(
    "raw",
    [
        "{",
        '{"schema_version":1,"schema_version":1,"sessions":[]}',
        '{"schema_version":2,"sessions":[]}',
        '{"schema_version":true,"sessions":[]}',
        '{"schema_version":1,"sessions":{}}',
        '{"schema_version":1,"sessions":[1]}',
        '{"schema_version":1,"sessions":[{"server":"http://host","username":"alice"}]}',
        (
            '{"schema_version":1,"sessions":['
            '{"server":"ftp://host","username":"alice","token":"t","expires_at":1}]}'
        ),
        (
            '{"schema_version":1,"sessions":['
            '{"server":"http://host","username":"bad user","token":"t","expires_at":1}]}'
        ),
        (
            '{"schema_version":1,"sessions":['
            '{"server":"http://host","username":"alice","token":"has space","expires_at":1}]}'
        ),
        (
            '{"schema_version":1,"sessions":['
            '{"server":"http://host","username":"alice","token":"t","expires_at":true}]}'
        ),
        (
            '{"schema_version":1,"sessions":['
            '{"server":"http://host","username":"alice","token":"t","expires_at":1,"extra":2}]}'
        ),
        (
            '{"schema_version":1,"sessions":['
            '{"server":"http://host","username":"alice","token":"one","expires_at":1},'
            '{"server":"http://host","username":"alice","token":"two","expires_at":2}]}'
        ),
    ],
)
def test_session_store_rejects_malformed_data(raw: str) -> None:
    with pytest.raises(SessionValidationError):
        SessionStore.from_json(raw)


def test_session_validation_errors_do_not_include_token() -> None:
    token = "secret token with spaces"
    with pytest.raises(SessionValidationError) as exc_info:
        _session(token=token)
    assert token not in str(exc_info.value)


def test_session_store_save_cleans_temp_file_on_replace_failure(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    def fail_replace(source: object, target: object) -> None:
        raise OSError("replace failed")

    monkeypatch.setattr("securechat.session.os.replace", fail_replace)
    target = tmp_path / "sessions.json"
    with pytest.raises(OSError):
        SessionStore([_session()]).save(target)
    assert not target.exists()
    assert list(tmp_path.iterdir()) == []

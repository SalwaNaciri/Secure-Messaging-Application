import pytest
from conftest import FAST_ARGON2, PASSWORD
from fastapi.testclient import TestClient

from securechat.server.app import create_app
from securechat.server.config import Settings
from securechat.server.security import (
    Argon2Params,
    PasswordService,
    hash_token,
    new_session_token,
)


def db(client):
    return client.app.state.db


# --- hashing -----------------------------------------------------------------


def test_password_hash_is_argon2id_with_per_user_salt():
    service = PasswordService(FAST_ARGON2)
    first, second = service.hash(PASSWORD), service.hash(PASSWORD)
    assert first.startswith("$argon2id$")
    assert first != second  # different random salts
    assert service.verify(first, PASSWORD)
    assert not service.verify(first, "wrong password!!")
    assert not service.verify(None, PASSWORD)
    assert not service.verify("not-a-hash", PASSWORD)


def test_session_tokens_are_random_and_hashed():
    token1, digest1 = new_session_token()
    token2, _ = new_session_token()
    assert token1 != token2
    assert len(token1) >= 43  # 32 random bytes, base64url
    assert digest1 == hash_token(token1) != token1


# --- registration -------------------------------------------------------------


def test_register_success_stores_only_the_hash(client, register):
    response = register("alice")
    assert response.status_code == 201
    assert response.json() == {"username": "alice"}
    stored = db(client).execute("SELECT password_hash FROM users WHERE username='alice'")
    password_hash = stored.fetchone()["password_hash"]
    assert password_hash.startswith("$argon2id$")
    assert PASSWORD not in password_hash


def test_register_duplicate_username(register):
    register("alice")
    response = register("alice")
    assert response.status_code == 409


@pytest.mark.parametrize("username", ["Al", "Alice", "al ice", "a" * 33, "bob;drop"])
def test_register_rejects_invalid_usernames(register, username):
    assert register(username).status_code == 422


def test_register_rejects_short_password(register):
    assert register("alice", "short").status_code == 422


# --- login --------------------------------------------------------------------


def test_login_success_returns_token_stored_hashed(client, register):
    register("alice")
    response = client.post("/login", json={"username": "alice", "password": PASSWORD})
    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer"
    row = db(client).execute("SELECT token_hash, expires_at FROM sessions").fetchone()
    assert row["token_hash"] == hash_token(body["token"])
    assert row["expires_at"] == body["expires_at"]
    assert body["token"] not in row["token_hash"]


def test_wrong_password_and_unknown_user_give_the_same_error(client, register):
    register("alice")
    wrong = client.post("/login", json={"username": "alice", "password": "wrong password!"})
    unknown = client.post("/login", json={"username": "nobody", "password": PASSWORD})
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()
    assert db(client).execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0


def test_login_rehashes_when_parameters_change(tmp_path):
    settings = Settings(db_path=str(tmp_path / "s.db"), argon2=FAST_ARGON2)
    with TestClient(create_app(settings)) as client:
        client.post("/register", json={"username": "alice", "password": PASSWORD})
        old = db(client).execute("SELECT password_hash FROM users").fetchone()[0]

    stronger = Argon2Params(time_cost=2, memory_cost_kib=16, parallelism=1)
    settings = Settings(db_path=str(tmp_path / "s.db"), argon2=stronger)
    with TestClient(create_app(settings)) as client:
        response = client.post("/login", json={"username": "alice", "password": PASSWORD})
        assert response.status_code == 200
        new = db(client).execute("SELECT password_hash FROM users").fetchone()[0]
    assert new != old and "t=2" in new


# --- authenticated requests ---------------------------------------------------


def test_me_requires_a_valid_token(client, login):
    token = login("alice")
    assert client.get("/me", headers={"Authorization": f"Bearer {token}"}).json() == {
        "username": "alice"
    }
    assert client.get("/me").status_code == 401
    assert client.get("/me", headers={"Authorization": "Bearer forged"}).status_code == 401


def test_expired_session_is_rejected(tmp_path):
    settings = Settings(db_path=str(tmp_path / "s.db"), argon2=FAST_ARGON2, session_ttl_seconds=0)
    with TestClient(create_app(settings)) as client:
        client.post("/register", json={"username": "alice", "password": PASSWORD})
        token = client.post("/login", json={"username": "alice", "password": PASSWORD}).json()[
            "token"
        ]
        response = client.get("/me", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 401

import pytest
from fastapi.testclient import TestClient

from securechat.server.app import create_app
from securechat.server.config import Settings
from securechat.server.security import Argon2Params

# Cheap Argon2id parameters keep the test suite fast; production uses the defaults.
FAST_ARGON2 = Argon2Params(time_cost=1, memory_cost_kib=8, parallelism=1)
PASSWORD = "correct horse battery"


@pytest.fixture
def settings(tmp_path):
    return Settings(db_path=str(tmp_path / "server.db"), argon2=FAST_ARGON2)


@pytest.fixture
def client(settings):
    with TestClient(create_app(settings)) as test_client:
        yield test_client


@pytest.fixture
def register(client):
    def _register(username: str, password: str = PASSWORD):
        return client.post("/register", json={"username": username, "password": password})

    return _register


@pytest.fixture
def login(client, register):
    def _login(username: str, password: str = PASSWORD) -> str:
        register(username, password)
        response = client.post("/login", json={"username": username, "password": password})
        assert response.status_code == 200, response.text
        return response.json()["token"]

    return _login

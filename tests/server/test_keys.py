import base64

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa


def rsa_pem(bits=3072):
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    return (
        key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )


def ed25519_b64():
    raw = (
        ed25519.Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )
    return base64.b64encode(raw).decode()


@pytest.fixture(scope="module")
def keys():
    return {"rsa_public_pem": rsa_pem(), "ed25519_public_b64": ed25519_b64()}


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def test_publish_and_lookup(client, login, keys):
    token = login("alice")
    response = client.put("/keys", json=keys, headers=auth(token))
    assert response.status_code == 200
    found = client.get("/keys/alice").json()
    assert found["rsa_public_pem"] == keys["rsa_public_pem"]
    assert found["ed25519_public_b64"] == keys["ed25519_public_b64"]
    assert "fingerprint" not in found  # computed and pinned by clients, not the server


def test_republish_replaces_keys(client, login, keys):
    token = login("alice")
    client.put("/keys", json=keys, headers=auth(token))
    new = dict(keys, ed25519_public_b64=ed25519_b64())
    client.put("/keys", json=new, headers=auth(token))
    assert client.get("/keys/alice").json()["ed25519_public_b64"] == new["ed25519_public_b64"]


def test_publish_requires_authentication(client, keys):
    assert client.put("/keys", json=keys).status_code == 401


def test_lookup_unknown_user(client):
    assert client.get("/keys/nobody").status_code == 404


@pytest.mark.parametrize(
    "override",
    [
        {"rsa_public_pem": "not a pem"},
        {"ed25519_public_b64": "not base64!"},
        {"ed25519_public_b64": base64.b64encode(b"short").decode()},
    ],
)
def test_invalid_keys_are_rejected(client, login, keys, override):
    token = login("alice")
    assert client.put("/keys", json=dict(keys, **override), headers=auth(token)).status_code == 422


def test_rsa_key_must_be_3072_bits(client, login, keys):
    token = login("alice")
    weak = dict(keys, rsa_public_pem=rsa_pem(2048))
    assert client.put("/keys", json=weak, headers=auth(token)).status_code == 422

"""Public key directory: publish and look up users' public keys.

- ``PUT /keys`` (authenticated) ``{rsa_public_pem, ed25519_public_b64}``:
  the RSA key must be a PEM SubjectPublicKeyInfo of exactly 3072 bits, the
  Ed25519 key 32 raw bytes in base64. Replaces the user's previous keys.
- ``GET /keys/{username}`` → the published keys, or 404.

The server is not trusted for the user-to-key binding: it does not compute or
serve fingerprints. Clients compute them, pin them on first use and fail hard
when they change (see the threat model and ADR 0001).
"""

import base64
import binascii
import time

from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from fastapi import APIRouter, HTTPException, Request, status
from pydantic import BaseModel, Field

from securechat.server.auth import CurrentUser

RSA_KEY_BITS = 3072

router = APIRouter()


class PublicKeys(BaseModel):
    rsa_public_pem: str = Field(max_length=4096)
    ed25519_public_b64: str = Field(max_length=64)


def _validate(keys: PublicKeys) -> None:
    try:
        rsa_key = load_pem_public_key(keys.rsa_public_pem.encode("ascii"))
    except (ValueError, TypeError, UnicodeEncodeError):
        raise HTTPException(422, "rsa_public_pem is not a valid PEM public key") from None
    if not isinstance(rsa_key, rsa.RSAPublicKey) or rsa_key.key_size != RSA_KEY_BITS:
        raise HTTPException(422, f"rsa_public_pem must be an RSA-{RSA_KEY_BITS} key")
    try:
        raw = base64.b64decode(keys.ed25519_public_b64, validate=True)
        ed25519.Ed25519PublicKey.from_public_bytes(raw)
    except (binascii.Error, ValueError):
        raise HTTPException(422, "ed25519_public_b64 must be 32 raw bytes in base64") from None


@router.put("/keys")
def publish_keys(body: PublicKeys, user: CurrentUser, request: Request) -> dict:
    _validate(body)
    request.app.state.db.execute(
        "INSERT INTO public_keys (user_id, rsa_public_pem, ed25519_public_b64, updated_at) "
        "VALUES (?, ?, ?, ?) ON CONFLICT(user_id) DO UPDATE SET "
        "rsa_public_pem = excluded.rsa_public_pem, "
        "ed25519_public_b64 = excluded.ed25519_public_b64, updated_at = excluded.updated_at",
        (user.id, body.rsa_public_pem, body.ed25519_public_b64, int(time.time())),
    )
    return {"username": user.username, "status": "published"}


@router.get("/keys/{username}")
def lookup_keys(username: str, request: Request) -> dict:
    row = request.app.state.db.execute(
        "SELECT u.username, k.rsa_public_pem, k.ed25519_public_b64, k.updated_at "
        "FROM public_keys k JOIN users u ON u.id = k.user_id WHERE u.username = ?",
        (username,),
    ).fetchone()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no published keys for this user")
    return dict(row)

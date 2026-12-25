"""Conversion between local/public key formats and the relay server API."""

from __future__ import annotations

import base64
import binascii
from collections.abc import Mapping

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from securechat.fingerprints import FingerprintError, PeerPublicKeys
from securechat.keystore import RSA_KEY_SIZE, Keystore
from securechat.protocol.envelope import EnvelopeValidationError, decode_b64url


class KeyExchangeError(ValueError):
    """Raised when local or server-supplied public keys are malformed."""


def _load_spki_der(encoded: str, field: str) -> object:
    try:
        der = decode_b64url(encoded, field=field)
        return serialization.load_der_public_key(der)
    except (EnvelopeValidationError, ValueError, TypeError, UnsupportedAlgorithm):
        raise KeyExchangeError(f"{field} is not a valid DER SPKI public key") from None


def server_key_payload(keystore: Keystore) -> dict[str, str]:
    """Return the server's ``PUT /keys`` payload from a local keystore."""
    if not isinstance(keystore, Keystore):
        raise KeyExchangeError("keystore must be a Keystore")
    rsa_key = _load_spki_der(keystore.rsa.public_key, "keystore rsa public key")
    if not isinstance(rsa_key, rsa.RSAPublicKey) or rsa_key.key_size != RSA_KEY_SIZE:
        raise KeyExchangeError(f"keystore RSA key must be RSA-{RSA_KEY_SIZE}")
    ed_key = _load_spki_der(keystore.ed25519.public_key, "keystore ed25519 public key")
    if not isinstance(ed_key, ed25519.Ed25519PublicKey):
        raise KeyExchangeError("keystore signing key must be Ed25519")
    rsa_pem = rsa_key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    raw_ed = ed_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {
        "rsa_public_pem": rsa_pem.decode("ascii"),
        "ed25519_public_b64": base64.b64encode(raw_ed).decode("ascii"),
    }


def peer_keys_from_server(username: str, payload: Mapping[str, object]) -> PeerPublicKeys:
    """Validate a server key lookup response and convert it to PeerPublicKeys."""
    if not isinstance(payload, Mapping):
        raise KeyExchangeError("key lookup response must be a JSON object")
    if payload.get("username") != username:
        raise KeyExchangeError("key lookup response username does not match")
    rsa_pem = payload.get("rsa_public_pem")
    ed_b64 = payload.get("ed25519_public_b64")
    if not isinstance(rsa_pem, str) or not isinstance(ed_b64, str):
        raise KeyExchangeError("key lookup response is missing public keys")
    try:
        rsa_key = serialization.load_pem_public_key(rsa_pem.encode("ascii"))
    except (ValueError, TypeError, UnicodeEncodeError, UnsupportedAlgorithm):
        raise KeyExchangeError("published rsa_public_pem is not a valid PEM public key") from None
    if not isinstance(rsa_key, rsa.RSAPublicKey) or rsa_key.key_size != RSA_KEY_SIZE:
        raise KeyExchangeError(f"published RSA key must be RSA-{RSA_KEY_SIZE}")
    try:
        raw_ed = base64.b64decode(ed_b64, validate=True)
        ed_key = ed25519.Ed25519PublicKey.from_public_bytes(raw_ed)
    except (binascii.Error, ValueError):
        raise KeyExchangeError("published ed25519_public_b64 is not a valid Ed25519 key") from None
    try:
        return PeerPublicKeys.from_public_keys(
            username,
            rsa_public_key=rsa_key,
            ed25519_public_key=ed_key,
        )
    except FingerprintError:
        raise KeyExchangeError("published public keys are invalid") from None


def load_peer_key_objects(
    peer_keys: PeerPublicKeys,
) -> tuple[rsa.RSAPublicKey, ed25519.Ed25519PublicKey]:
    """Decode validated PeerPublicKeys into cryptography public-key objects."""
    if not isinstance(peer_keys, PeerPublicKeys):
        raise KeyExchangeError("peer_keys must be PeerPublicKeys")
    rsa_key = _load_spki_der(peer_keys.rsa_public_key, "peer RSA public key")
    if not isinstance(rsa_key, rsa.RSAPublicKey) or rsa_key.key_size != RSA_KEY_SIZE:
        raise KeyExchangeError(f"peer RSA key must be RSA-{RSA_KEY_SIZE}")
    ed_key = _load_spki_der(peer_keys.ed25519_public_key, "peer Ed25519 public key")
    if not isinstance(ed_key, ed25519.Ed25519PublicKey):
        raise KeyExchangeError("peer signing key must be Ed25519")
    return rsa_key, ed_key


__all__ = [
    "KeyExchangeError",
    "load_peer_key_objects",
    "peer_keys_from_server",
    "server_key_payload",
]

"""Relay server: authentication, public key directory and ciphertext relay.

The server is trusted for availability only. It never receives plaintext or
private keys: message envelopes are opaque ciphertext produced by the clients.
"""

from securechat.server.app import create_app

__all__ = ["create_app"]

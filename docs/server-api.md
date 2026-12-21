# Relay server API (minimal, M2–M3)

Code: `src/securechat/server/`. Run locally with `python -m securechat.server` (plain HTTP on `127.0.0.1:8443` until TLS lands in #36: **local use only**).

The server is trusted for availability only. It stores Argon2id password hashes, hashed session tokens and public keys; it never receives plaintext or private keys and never inspects message envelopes.

## HTTP

| Method & path | Auth | Body | Success | Errors |
| --- | --- | --- | --- | --- |
| `GET /health` | — | — | `{status, version, schema_version}` | |
| `POST /register` | — | `{username, password}` | 201 `{username}` | 409 taken, 422 invalid |
| `POST /login` | — | `{username, password}` | 200 `{token, token_type: "bearer", expires_at}` | 401 (same message for unknown user and wrong password) |
| `GET /me` | Bearer | — | `{username}` | 401 |
| `PUT /keys` | Bearer | `{rsa_public_pem, ed25519_public_b64}` | `{username, status: "published"}` | 401, 422 |
| `GET /keys/{username}` | — | — | `{username, rsa_public_pem, ed25519_public_b64, updated_at}` | 404 |

- Usernames: `^[a-z0-9_]{3,32}$`. Passwords: 12–1024 characters.
- Session tokens: 256-bit random, returned once at login. Only their SHA-256 hash is stored. They expire after `SECURECHAT_SESSION_TTL_SECONDS` (default 3600). Logout and revocation come in #34.
- Keys: the RSA key is a PEM SubjectPublicKeyInfo of exactly 3072 bits. The Ed25519 key is its 32 raw bytes in base64. The server does **not** compute fingerprints: clients compute and pin them.

## WebSocket `/ws`

JSON text frames, at most 64 KiB each.

1. Client → `{"type": "auth", "token": "<token>"}` as the first frame (within 10 s; the token is not put in the URL so it never reaches access logs).
   Server → `{"type": "ready", "username": "alice"}`, or `{"type": "error", "code": "unauthorized"}` and close code **4401**.
2. Client → `{"type": "send", "to": "bob", "id": "<client id, optional>", "envelope": {...}}`.
   - The recipient receives `{"type": "message", "server_id", "from": "alice", "received_at", "envelope"}`. `envelope` is forwarded byte-for-byte as an opaque JSON object. `from` is always the authenticated sender, never a value supplied by the client.
   - The sender receives `{"type": "ack", "id", "server_id", "status": "delivered"}`.
3. Errors (the socket stays open): `{"type": "error", "id", "code"}` with `recipient_offline` (the offline queue arrives in #39), `unknown_recipient`, `invalid_message` or `too_large`.
4. The session is checked again on every frame: an expired or revoked session gets `unauthorized` and is closed with code 4401.

Recipients must still verify the signature and the bound header fields (sender, recipient, counter, timestamp, message ID), and enforce replay protection themselves, because the relay is not trusted.

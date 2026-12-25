# Client/Server API Contract

- **Issue:** #6 (shared interface for client and server)
- **Related:** `docs/envelope-spec.md`, issues #32–#41

This is the minimal contract for the CLI client (Salwa) and the FastAPI server
(Chaimaa). The server authenticates users, stores public keys, and relays
ciphertext-only envelopes. It must never receive private keys or plaintext
messages.

## 1. Transport and conventions

- Default origin: `http://127.0.0.1:8443`; REST base path `/api/v1`.
- WebSocket endpoint: `ws://127.0.0.1:8443/ws`.
- TLS is not implemented in the current prototype; use plain HTTP/WS only on loopback or a trusted local network.
- JSON request/response bodies use UTF-8 and `Content-Type: application/json`.
- Maximum request body: `1 MiB` (`413 payload_too_large` above that).
- Public keys are unpadded base64url of DER SubjectPublicKeyInfo (SPKI):
  RSA-3072 public key in `rsa_public_key`, Ed25519 public key in
  `ed25519_public_key`. Key IDs follow `docs/envelope-spec.md` (SHA-256 hex of
  DER SPKI) and are recomputed by the client.
- All endpoints except `register` and `login` require
  `Authorization: Bearer <session_token>`. Session tokens are random opaque
  values; never log them. WebSocket authentication uses the same header (do not
  put tokens in query strings).
- Envelope objects have exactly the 13 fields in `docs/envelope-spec.md`.

## 2. REST endpoints

### `POST /api/v1/register`

Request:

```json
{
  "username": "alice",
  "password": "correct horse battery staple",
  "rsa_public_key": "<unpadded base64url DER SPKI>",
  "ed25519_public_key": "<unpadded base64url DER SPKI>"
}
```

- Passwords are stored only as Argon2id hashes with a per-user salt.
- Usernames use `^[A-Za-z0-9_.-]{1,64}$`.
- Response `201`:

```json
{
  "username": "alice",
  "rsa_key_id": "<64 lowercase hex>",
  "ed25519_key_id": "<64 lowercase hex>"
}
```

- Errors: `400 invalid_request`, `409 username_taken`.

### `POST /api/v1/login`

Request: `{"username": "alice", "password": "..."}`

Response `200`:

```json
{
  "access_token": "<opaque random token>",
  "token_type": "Bearer",
  "expires_at": 1790000000
}
```

`expires_at` is Unix epoch **seconds** UTC. Errors: `401 invalid_credentials`,
`423 account_locked`, `429 rate_limited`.

### `POST /api/v1/logout`

Authenticated. Revokes the current session. Response `204` with no body.

### `GET /api/v1/users/{username}/keys`

Authenticated public-key lookup. Response `200`:

```json
{
  "username": "bob",
  "rsa_public_key": "<base64url DER SPKI>",
  "ed25519_public_key": "<base64url DER SPKI>",
  "rsa_key_id": "<64 lowercase hex>",
  "ed25519_key_id": "<64 lowercase hex>"
}
```

The client verifies the returned key IDs against the keys and applies
fingerprint/TOFU pinning; the server's key binding is not trusted. Errors:
`404 user_not_found`.

### `POST /api/v1/messages`

Authenticated send of a ciphertext-only envelope. Request body is the envelope
JSON object from `docs/envelope-spec.md` (for example `sender_id`, `recipient_id`,
`message_id`, etc.).

The server validates authentication, `sender_id == authenticated user`, the
recipient exists, envelope shape, signature/AAD where implemented, and
replay/ordering rules; it never decrypts. It stores the envelope, queues it for
offline delivery, and pushes it over WebSocket if the recipient is online.

Response `202`:

```json
{"message_id": "...", "status": "accepted"}
```

Errors: `400 invalid_request`, `403 forbidden` (sender mismatch),
`404 user_not_found`, `409 replay_detected`, `413 payload_too_large`,
`422 invalid_envelope`, `422 signature_invalid`, `422 aad_mismatch`,
`429 rate_limited`.

### `GET /api/v1/inbox`

Authenticated offline-inbox fallback. Returns queued envelopes for the
authenticated recipient without plaintext:

```json
[
  {"envelope": {"version": 1, "sender_id": "...", "...": "..."}}
]
```

Real-time delivery is normally pushed over WebSocket; the server must not
duplicate-deliver a message that has already been removed by an ack. Delivery
is at-least-once from the client perspective, so the recipient client still
enforces replay protection.

### `POST /api/v1/inbox/{message_id}/ack`

Authenticated acknowledgement that the client consumed an envelope from its
inbox. Idempotent; removes the queued copy. Response `204` with no body. Errors:
`404 message_not_found`.

## 3. WebSocket `/ws`

Connect with `Authorization: Bearer <session_token>`. The server pushes
ciphertext-only envelopes; it never sends plaintext.

Server-to-client frames:

```json
{"type": "message", "envelope": {"version": 1, "sender_id": "...", "...": "..."}}
{"type": "receipt_ack", "message_id": "..."}
{"type": "error", "code": "invalid_envelope", "message": "..."}
{"type": "pong"}
```

Client-to-server frames:

```json
{"type": "receipt", "message_id": "..."}
{"type": "ping"}
```

- On connect, the server pushes queued `message` frames (same envelopes as
  `GET /inbox`) followed by live messages.
- After processing a `message` frame, the recipient sends
  `{"type": "receipt", "message_id": "..."}`; the server removes the queued copy
  and replies `receipt_ack`. Rejected messages are still acknowledged at the
  transport layer so they are not redelivered forever; cryptographic rejection
  and evidence logging happen locally on the client.
- Unauthenticated or expired connections are closed with code `4401` after an
  optional `error` frame. Malformed frames receive `error` with
  `invalid_request` or `invalid_envelope`.

## 4. Error codes

Error responses use:

```json
{"error": {"code": "invalid_credentials", "message": "Invalid username or password."}}
```

| HTTP | Code | When |
|---|---|---|
| 400 | `invalid_request` | Malformed JSON, missing field, bad encoding |
| 401 | `invalid_credentials` | Wrong username/password |
| 401 | `unauthenticated` | Missing or invalid bearer token |
| 401 | `session_expired` / `session_revoked` | Session no longer valid |
| 403 | `forbidden` | Envelope `sender_id` does not match session user |
| 404 | `user_not_found` / `message_not_found` | Unknown user or inbox entry |
| 409 | `username_taken` | Registration conflict |
| 409 | `replay_detected` | Duplicate message ID or non-increasing counter |
| 413 | `payload_too_large` | Body exceeds `1 MiB` |
| 422 | `invalid_envelope` | Envelope schema/field constraint failed |
| 422 | `signature_invalid` / `aad_mismatch` | Envelope integrity checks failed |
| 423 | `account_locked` | Lockout after repeated failed logins |
| 429 | `rate_limited` | Login/message rate limit exceeded |
| 500 | `internal_error` | Unexpected server error (no secrets in message) |

Client-local rejection codes (CLI/evidence, not sent by the server unless
mapped): `tampered_message`, `replayed_message`, `unknown_key`, `key_changed`,
`invalid_signature`, `invalid_envelope`.

## 5. Security invariants

- Server storage and logs contain envelopes/ciphertext and minimal metadata
  only: no plaintext, private keys, passwords, or session tokens.
- Signature and AAD verification MUST also run on the recipient client
  (#40/#41), because a compromised server is in the threat model.
- TLS protects transport in addition to end-to-end encryption.
- All attack tests and traffic captures run only inside the isolated lab
  (`internal: true` Compose network) with synthetic users/data.

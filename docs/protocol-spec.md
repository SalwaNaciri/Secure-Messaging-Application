# Secure Messaging Protocol Specification

- **Version:** `1`
- **Related:** `docs/envelope-spec.md`, `docs/server-api.md`, `docs/replay-protection.md`, `docs/adr/0001-crypto-parameters.md`
- **Reference code:** `src/securechat/protocol/`, `src/securechat/crypto/`, `src/securechat/server/`, `src/securechat/fingerprints.py`, `src/securechat/tofu.py`, `src/securechat/replay.py`

## 1. Overview

The protocol connects two clients through a relay server. Clients authenticate with the server, publish and look up public keys, and exchange end-to-end encrypted message envelopes. The server is trusted only for availability: it stores Argon2id password hashes, SHA-256 session-token hashes, public keys and (schema only, at present) a ciphertext message queue. It never receives plaintext or private keys and forwards message envelopes as opaque JSON.

A message is a 13-field JSON envelope defined in `docs/envelope-spec.md`:

- `version` (`1`), `sender_id`, `recipient_id`, `message_id` (canonical UUIDv4), `counter` (per-sender monotonic integer starting at `0`), `timestamp` (Unix milliseconds);
- `nonce` (96-bit), `wrapped_key` (384-byte RSA-3072 OAEP-SHA256 wrapping of a fresh 256-bit AES key), `ciphertext`, `tag` (128-bit AES-256-GCM tag);
- `signature` (64-byte Ed25519 signature over canonical signing bytes);
- `sender_key_id` and `recipient_key_id` (64 lowercase hex characters; SHA-256 of the DER SubjectPublicKeyInfo of the sender's Ed25519 key and the recipient's RSA key respectively).

Canonical JSON sorts object keys, has no insignificant whitespace and uses UTF-8 without BOM or trailing newline. The Ed25519 signature covers every envelope field except `signature`. AES-256-GCM authenticates the five header fields `sender_id`, `recipient_id`, `message_id`, `counter` and `timestamp` as canonical AAD. Key IDs and fingerprint verification use vetted libraries only (`cryptography`, `argon2-cffi`); no custom cryptographic primitives are defined.

## 2. Registration and login

The server exposes JSON HTTP endpoints under `src/securechat/server/`:

### Registration

`POST /register` accepts `{username, password}`.

- Usernames must match `^[a-z0-9_]{3,32}$`.
- Passwords must contain 12–1024 characters.
- On success the server hashes the password with Argon2id (`argon2-cffi`, random 16-byte salt, default parameters `t=3`, `m=64 MiB`, `p=4`) and stores only the hash and username. It returns `201 {"username": "..."}`.
- A duplicate username returns `409`; invalid input returns `422`.

### Login

`POST /login` accepts `{username, password}` and returns:

```json
{"token": "<session token>", "token_type": "bearer", "expires_at": 1766000000}
```

- Unknown users are verified against a dummy Argon2id hash and wrong passwords against the stored hash, so both cases take the same verification path and return the same `401` message (`invalid username or password`).
- The session token is a 256-bit random value from `secrets`. The server stores only its SHA-256 hash in `sessions` with `created_at`, `expires_at` (default TTL 3600 seconds, configurable with `SECURECHAT_SESSION_TTL_SECONDS`) and optional `revoked_at`.
- `GET /me` with `Authorization: Bearer <token>` returns `{"username": "..."}` while the session is unexpired and not revoked; otherwise it returns `401`.

There are no logout, session-revocation, rate-limiting or account-lockout endpoints in the current implementation.

## 3. Key publication and lookup

### Publishing

`PUT /keys` requires a valid Bearer session token and accepts:

```json
{"rsa_public_pem": "-----BEGIN PUBLIC KEY-----...", "ed25519_public_b64": "..."}
```

- `rsa_public_pem` must be a SubjectPublicKeyInfo PEM public key and exactly RSA-3072.
- `ed25519_public_b64` must be the 32 raw Ed25519 public-key bytes encoded in base64.
- The server validates both keys and upserts the user's `public_keys` row, replacing any previous keys. It returns `{"username": "...", "status": "published"}`.
- Invalid or missing authentication returns `401`; invalid key material returns `422`.

### Lookup

`GET /keys/{username}` is unauthenticated. It returns:

```json
{"username": "bob", "rsa_public_pem": "...", "ed25519_public_b64": "...", "updated_at": 1766000000}
```

or `404` when the user has no published keys. The server does not compute or serve fingerprints. Clients derive key IDs from the public keys and must verify the user-to-key binding themselves using SHA-256 fingerprints and the TOFU store (`securechat.fingerprints.PeerPublicKeys`, `securechat.tofu.TofuStore`). The fingerprint is the SHA-256 of canonical UTF-8 JSON containing the domain label, schema version, username and both public keys/key IDs.

## 4. Sending a message

The sending client performs the following steps using the protocol and crypto modules:

1. Look up the recipient's keys with `GET /keys/{recipient_id}` and build a validated `PeerPublicKeys` object.
2. Compute the peer fingerprint and check/pin it in the local `TofuStore`. A first-use check pins the fingerprint; a changed key set raises `TofuMismatchError` and must not be silently replaced. An explicit reset or repin is required.
3. Choose a new canonical UUIDv4 `message_id`, the next per-sender `counter` (starts at `0` and increments by `1`) and a current UTC `timestamp` in milliseconds.
4. Encrypt the UTF-8 plaintext with `encrypt_message` from `securechat.crypto.hybrid`: a fresh random 256-bit AES key and 96-bit nonce are used for AES-256-GCM, and the AES key is wrapped for the recipient's RSA-3072 key with RSA-OAEP (SHA-256/MGF1-SHA256). The five header fields are bound as AAD.
5. Build the `MessageEnvelope` and sign its canonical signing bytes (all fields except `signature`) with the sender's Ed25519 private key using `sign_envelope`.
6. Open the authenticated WebSocket `/ws` and send the first frame `{"type": "auth", "token": "<session token>"}` within 10 seconds. Wait for `{"type": "ready", "username": "..."}`.
7. Send `{"type": "send", "id": "<optional client id>", "to": "<recipient>", "envelope": <13-field envelope>}`. The server forwards the envelope unchanged to the recipient's open connections as `{"type": "message", "server_id": "...", "from": "<authenticated sender>", "received_at": <seconds>, "envelope": ...}` and returns `{"type": "ack", "id": "...", "server_id": "...", "status": "delivered"}` to the sender when at least one recipient connection receives it.

The server validates only the frame shape, recipient existence, session validity and size (64 KiB default maximum per frame). It never parses or verifies the envelope contents, never reads plaintext and never logs the envelope. `from` is always the authenticated sender, regardless of any client-supplied value.

## 5. Receiving and verification order

The recipient client processes each `message` frame in this exact order:

1. **Recipient check and strict envelope validation.** Parse the envelope with `MessageEnvelope.from_json`, which rejects non-objects, duplicate keys, missing or extra fields, wrong types, invalid IDs/base64url/lengths and `version != 1`. Verify that `recipient_id` is the local user and that `recipient_key_id` matches the local user's RSA public key ID (SHA-256 of DER SPKI). Reject on any mismatch.
2. **TOFU check of the sender's keys.** Obtain the sender keys from `GET /keys/{sender_id}` (or the local pinned record), validate them as `PeerPublicKeys`, and check that the sender's Ed25519 public key ID matches `sender_key_id`. Compute the fingerprint and call `TofuStore.check(peer_keys)`: first use pins the fingerprint; a matching pin succeeds; a different key set raises `TofuMismatchError` and is rejected without updating the pin. The client must not use unverified keys.
3. **Signature verification.** Verify the Ed25519 signature with the sender's verified public key over the canonical signing bytes of every field except `signature` (`verify_envelope` returns `False` for a malformed envelope, invalid signature or wrong key). Reject before decrypting on failure.
4. **Decryption and authentication.** Unwrap the AES key with the recipient's RSA-3072 private key using RSA-OAEP-SHA256 and decrypt with AES-256-GCM using the envelope `nonce`, `tag` and canonical AAD bytes of `sender_id`, `recipient_id`, `message_id`, `counter` and `timestamp`. `decrypt_message` raises `HybridDecryptionError` on key-unwrap or authentication failure; no plaintext is released.
5. **Replay and ordering protection.** Only after signature and decryption succeed, call `ReplayGuard.accept(envelope)` (or `check` for a non-mutating check). It enforces:
   - `message_id` has never been accepted before (`duplicate_message_id`);
   - `counter` is strictly greater than the last accepted counter for the same `sender_id` (`counter_not_increasing`; gaps are allowed);
   - `timestamp` is within ±300,000 ms of the recipient clock (`timestamp_too_old` / `timestamp_in_future`).

   Rejections raise `ReplayError` with `code == "replayed_message"` and the reason above. `accept` records the counter and message ID and, with `state_path`, persists them atomically. A corrupt state file raises `ReplayStateError` rather than silently resetting.
6. **Display.** Display the plaintext only after all checks pass. A failure at any earlier step must not write replay state or release plaintext.

## 6. Message sequence diagrams

### Register, login and publish keys

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant S as Relay server
    participant DB as SQLite
    C->>S: POST /register {username, password}
    S->>S: validate username and password
    S->>DB: store Argon2id password hash
    alt valid and username free
        S-->>C: 201 {username}
    else duplicate username
        S-->>C: 409 username already taken
    else invalid input
        S-->>C: 422 validation error
    end
    C->>S: POST /login {username, password}
    S->>DB: look up user and verify Argon2id (dummy hash if unknown)
    alt credentials valid
        S->>DB: store SHA-256(session token), expires_at
        S-->>C: 200 {token, token_type: bearer, expires_at}
    else credentials invalid
        S-->>C: 401 invalid username or password
    end
    C->>S: PUT /keys (Bearer token) {rsa_public_pem, ed25519_public_b64}
    S->>S: validate RSA-3072 PEM and Ed25519 public key
    S->>DB: upsert public_keys for user
    S-->>C: 200 {username, status: published}
```

### Send a message

```mermaid
sequenceDiagram
    autonumber
    participant A as Sender client
    participant S as Relay server
    participant B as Recipient client
    A->>S: GET /keys/{recipient}
    S-->>A: {username, rsa_public_pem, ed25519_public_b64, updated_at}
    A->>A: validate keys, compute fingerprint, check TOFU store
    A->>A: encrypt with fresh AES-256 key and RSA-OAEP, sign envelope with Ed25519
    A->>S: WebSocket /ws
    A->>S: {"type":"auth","token":"..."}
    S->>S: verify session token hash and expiry
    S-->>A: {"type":"ready","username":"..."}
    A->>S: {"type":"send","id":"...","to":"bob","envelope":{...}}
    alt recipient online
        S->>B: {"type":"message","server_id":"...","from":"alice","received_at":...,"envelope":{...}}
        S-->>A: {"type":"ack","id":"...","server_id":"...","status":"delivered"}
    else recipient offline
        S-->>A: {"type":"error","id":"...","code":"recipient_offline"}
    else unknown recipient
        S-->>A: {"type":"error","id":"...","code":"unknown_recipient"}
    else invalid frame or too large
        S-->>A: {"type":"error","id":"...","code":"invalid_message or too_large"}
    end
```

### Receive and verify

```mermaid
sequenceDiagram
    autonumber
    participant S as Relay server
    participant B as Recipient client
    participant T as TOFU store
    participant R as Replay guard
    S->>B: {"type":"message","server_id":"...","from":"alice","received_at":...,"envelope":{...}}
    B->>B: 1. strict parse; verify recipient_id and recipient_key_id
    B->>B: load sender keys from GET /keys/{sender_id} if needed
    B->>T: 2. check(PeerPublicKeys): pin first use or match existing
    alt TOFU mismatch
        T-->>B: TofuMismatchError
        B->>B: reject, do not pin, decrypt or update replay state
    else first use or matched
        T-->>B: TofuCheckResult
        B->>B: 3. verify Ed25519 signature over canonical signing bytes
        alt signature invalid
            B->>B: reject, no plaintext
        else signature valid
            B->>B: 4. unwrap AES key with RSA-OAEP and decrypt AES-256-GCM with AAD and tag
            alt decryption fails
                B->>B: reject, no plaintext
            else decrypted
                B->>R: 5. accept(envelope): duplicate, counter and timestamp checks
                alt replay or ordering or time window rejected
                    R-->>B: ReplayError (code replayed_message, reason)
                    B->>B: reject and discard plaintext
                else accepted
                    R-->>B: state updated
                    B->>B: 6. display plaintext
                end
            end
        end
    end
```

## 7. Errors

### HTTP errors

| Endpoint | Status | Meaning |
|---|---|---|
| `POST /register` | `201` / `409` / `422` | Created / username already taken / invalid input |
| `POST /login` | `200` / `401` | Token issued / invalid username or password (same message for both) |
| `GET /me` | `200` / `401` | Current username / missing, expired or revoked session |
| `PUT /keys` | `200` / `401` / `422` | Published / authentication failure / invalid key material |
| `GET /keys/{username}` | `200` / `404` | Published keys / no published keys for this user |
| `GET /health` | `200` | Status, version and schema version |

### WebSocket errors

Errors use `{"type": "error", "code": "<code>", "id": <client id or null>}`. Except for authentication failures, the socket stays open.

| Code | Cause | Behaviour |
|---|---|---|
| `unauthorized` | Missing/invalid/expired/revoked session token on auth frame, or session no longer valid while connected | Error frame then close code `4401` |
| `too_large` | Incoming frame exceeds `max_envelope_bytes` (default 65,536 bytes) | Reject frame, keep socket open |
| `invalid_message` | Frame is not a JSON object with `type: "send"`, a string `to` and a non-empty object `envelope` | Reject frame, keep socket open |
| `unknown_recipient` | Recipient username does not exist | Error to sender, keep socket open |
| `recipient_offline` | Recipient has no open WebSocket connection | Error to sender, keep socket open; offline queue is not implemented |

### Client-side validation and cryptographic errors

- `EnvelopeValidationError`: malformed JSON, wrong types, missing/extra fields, duplicate keys, invalid base64url/IDs/lengths or unsupported version. Fail closed.
- `EnvelopeSignatureError` or `verify_envelope(...) == False`: invalid signing input, wrong sender key or invalid signature; reject before decryption.
- `HybridDecryptionError`: RSA-OAEP key unwrap failed, AES-GCM authentication/tag/AAD failed or invalid ciphertext fields; no plaintext is returned.
- `TofuValidationError` / `TofuMismatchError`: invalid or corrupt TOFU store / peer key fingerprint differs from pin; mismatch is a hard failure and requires explicit reset/repin.
- `ReplayError` (`code == "replayed_message"`): `duplicate_message_id`, `counter_not_increasing`, `timestamp_too_old` or `timestamp_in_future`.
- `ReplayStateError`: persisted replay state cannot be read or has an unsupported version; fail closed.

## 8. Known limitations

- **No TLS:** the server currently runs plain HTTP/WebSocket on `127.0.0.1:8443` for local use only. No server or client TLS configuration exists yet.
- **No offline queue:** a recipient must have an open WebSocket connection; otherwise the sender receives `recipient_offline`. The `message_queue` table exists in the schema, but the relay does not store or deliver queued messages.
- **No rate limiting or account lockout:** the `failed_attempts` and `locked_until` columns exist in the schema, but no endpoints or logic enforce throttling or lockout yet.
- **No logout or session-revocation endpoint:** sessions expire by TTL and `revoked_at` is honoured when present, but no HTTP/WebSocket endpoint currently revokes a session.
- **Relay is intentionally opaque:** the server does not verify envelope signatures, AAD bindings or replay state; these checks are performed by the recipient client.

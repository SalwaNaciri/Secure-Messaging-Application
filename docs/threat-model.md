# Threat Model

This document defines what the secure messaging application protects, who may
attack it, where the trust boundaries are, and which control addresses each
threat. It is the reference for the protocol and the cryptographic design.

> Status: threat model for the current implementation. Sections 5–7 describe
> implemented controls and known gaps; refine as the protocol and implementation
> progress.

## 1. Scope

The system is a two-party end-to-end encrypted chat: a command-line client used
by each participant and a relay server that authenticates users, stores public
keys, and relays ciphertext. End-to-end encryption means only the sender and the
recipient can read message contents; the server never sees plaintext or private
keys.

## 2. Assets

| Asset | Sensitivity | Owner | Why it matters |
|---|---|---|---|
| Message contents | High | Sender/recipient | The primary confidentiality target. |
| Private keys (RSA decryption, Ed25519 signing) | Critical | Key owner on their device | Compromise breaks confidentiality and authenticity. |
| Passwords and passphrases | Critical | User | Protect accounts and the encrypted keystore. |
| Public key directory / user-to-key binding | High for integrity | Server | Correct binding prevents impersonation and key substitution. |
| Session tokens | Medium | User and server | Grant authenticated access to the relay. |
| Metadata (who, when, size) | Medium | Server and network | Partially exposed; minimizing and bounding it matters. |

## 3. Adversaries

| Adversary | Capabilities |
|---|---|
| Passive network eavesdropper | Reads all traffic on the wire. |
| Active network attacker / MITM | Can intercept, modify, drop, replay and reorder traffic. |
| Curious or compromised server | Reads its database, can drop, replay or reorder messages, and can substitute published public keys. |
| Device thief | Obtains the on-disk keystore of a user. |
| Malicious authenticated user | Tries to impersonate another user or replay accepted messages. |

## 4. Trust boundaries

- **Client device**: trusted while running; the keystore on disk is encrypted
  and only decrypted in memory with the user's passphrase.
- **Server**: trusted only for availability — to deliver messages and enforce
  account authentication. It is never trusted for confidentiality, integrity or
  the user-to-key binding. A compromised server can replay, drop, reorder and
  substitute public keys.
- **Network**: untrusted; TLS protects transport in addition to end-to-end
  encryption.
- **Public key directory**: untrusted for binding; users verify fingerprints
  out-of-band on first use (trust-on-first-use), and the client refuses to
  continue until the new fingerprint is verified out-of-band after a key change.

### Data flows

TLS protects every client–server exchange; the table shows what each party can
see once TLS terminates at the server.

| Data | Flow between client, network (TLS) and server | Plaintext | Encrypted | Hashed |
|---|---|---|---|---|
| Message | Sender client encrypts and signs the envelope, sends it over TLS to the server, which relays/stores the opaque envelope; the recipient client verifies and decrypts it. | Only on the sender and recipient clients. | End-to-end payload with AES-256-GCM; TLS protects transit; server stores ciphertext only. | Not applicable. |
| Public key | Client uploads RSA/Ed25519 public keys over TLS; server publishes them; recipients fetch them and verify fingerprints out-of-band. | Public keys are public on the client, in transit, and in the server directory. | TLS protects transport only; public keys are not encrypted at rest. | Fingerprint is SHA-256 over both public keys. |
| Password | Client sends the password to the server over TLS for registration/login; the server hashes it with Argon2id before storage. | Client input and server request memory only; never logged. | TLS protects transport only. | Salted Argon2id hash at rest. |
| Session token | Server generates a random token and returns it over TLS; the client sends it as a Bearer token over TLS; the server stores only its hash. | Client memory and request memory; raw token is not stored server-side. | TLS protects transport only. | SHA-256 hash at rest. |
| Private keys | Generated and kept on the client device; never sent over the network or to the server. | Only in client memory while unlocked. | Encrypted at rest in the local keystore; never in transit. | Not applicable. |

## 5. Assumptions

- The vetted libraries `cryptography` and `argon2-cffi` are correct and are used
  only through their documented primitives.
- The operating system provides a secure random number generator, used for
  salts, session tokens, message keys and nonces.
- Client endpoints and the server host are not compromised at runtime; the
  device-theft threat concerns only the encrypted keystore at rest.
- Users verify a peer's fingerprint out of band before relying on TOFU-pinned
  keys, and verify a changed fingerprint out of band before resetting or
  repinning a stored key set.
- Sender and recipient clocks are approximately synchronized: envelopes whose
  timestamp is more than 5 minutes older or newer than the recipient's clock
  are rejected.
- The current prototype assumes the relay is reached only over loopback or a
  trusted local network, because the server listens on plain HTTP/WebSocket and
  TLS is not implemented. This is a deployment assumption, not protection
  against a network attacker.

## 6. Out-of-scope threats and limitations

- **Transport security**: TLS is not implemented. The server listens on plain
  HTTP/WebSocket (local runs use `http://127.0.0.1:<port>`), so passwords,
  session tokens, public keys, envelope headers and metadata are exposed on an
  untrusted network. End-to-end encryption still protects message contents, but
  the prototype must only be used on loopback or a trusted local network.
- **Metadata protection**: the relay sees who talks to whom, when, how often,
  and approximate envelope sizes, as well as account names and public keys. It
  implements no padding, cover traffic, sealed sender or other metadata hiding.
- **Denial of service and abuse**: there is no rate limiting or account lockout.
  The schema reserves `failed_attempts` and `locked_until`, and the client maps
  423/429 responses, but the server never enforces either limit. Unlimited
  registration and login attempts can also consume CPU and memory through
  Argon2id. The relay only bounds individual frames (64 KiB) and the WebSocket
  auth wait (10 seconds); availability is out of scope.
- **Offline delivery**: no offline queue is implemented. The schema contains an
  unused `message_queue` table, and the relay answers `recipient_offline` when
  no live socket exists; there is no store, retry or later delivery, so message
  loss and availability are out of scope.
- **Compromised endpoint at runtime**: malware, administrator access, a
  debugger or a compromised host can read plaintext, decrypted private keys,
  passphrases and session tokens from memory or intercept the display. Python
  offers no secure memory wiping or remote attestation, so runtime endpoint
  compromise is out of scope.
- **Forward secrecy**: not implemented. Every message uses a fresh AES-256-GCM
  key, but that key is wrapped with the recipient's long-term RSA-3072 public
  key. Recovery of that static private key later decrypts previously recorded
  ciphertexts; there is no X25519 exchange, ratchet or post-compromise security.
- **Key and session recovery/revocation**: there is no PKI, revocation service,
  password-change/reset flow or logout/revocation endpoint. Sessions are
  checked for expiry and `revoked_at`, but Bearer tokens stay valid until their
  TTL (one hour by default) unless the database is changed directly. Republishing
  `PUT /keys` overwrites the stored keys with no history; peers' TOFU check
  rejects the change until a manual reset/repin after out-of-band verification.
  A lost keystore passphrase or lost private key cannot be recovered.
- **Multi-device and group messaging**: the protocol is two-party only. There
  is no group key management, multi-device key synchronization, device linking
  or verification; each username has one published RSA/Ed25519 key pair.
- **Side channels**: timing, cache, power and memory side channels in Python,
  the host or the cryptographic libraries are out of scope. Beyond using vetted
  primitives and a dummy Argon2id verification for unknown usernames, the
  application does not claim hardened constant-time behavior throughout.
- **Ed25519 key validation ambiguity**: validation accepts any 32 raw bytes as
  an Ed25519 public key. A 32-byte private seed has the same length and is also
  accepted by the public-key parser, so the server cannot detect a client that
  mistakenly publishes its private seed; seed secrecy depends on client-side
  handling.
- **Validation error reflection**: FastAPI/Pydantic validation failures return
  HTTP 422 with the submitted `input`. A malformed registration or oversized
  login payload can therefore echo the submitted password back in the response
  body; the app does not override the default error handler to redact it.
- **Attack lab isolation**: attack evidence is produced by an in-process local
  relay on `127.0.0.1` with temporary storage and synthetic keys. There is no
  Docker or network-isolated lab, and real-network attacker behavior is not
  modeled.

## 7. Threat to control mapping

| Threat | Control | Where in code | Test or evidence | Status |
|---|---|---|---|---|
| Eavesdropping on message contents | Fresh 256-bit AES-GCM key and 96-bit nonce per message; AES key wrapped with recipient RSA-3072 OAEP-SHA256; relay forwards the opaque envelope and stores/logs no plaintext. | `src/securechat/crypto/hybrid.py`, `src/securechat/inbox.py`, `src/securechat/server/relay.py` | `tests/test_hybrid.py::test_repeated_encryptions_use_fresh_keys_and_nonces`, `tests/test_inbox_e2e.py::test_inbox_end_to_end_plaintext_never_reaches_server_storage_or_logs`, `results/attacks/d-server-visibility.log` | implemented |
| Tampering with envelope, header or ciphertext | AES-GCM AEAD with canonical AAD binding sender, recipient, message ID, counter and timestamp; Ed25519 signature over all fields except signature; recipient verifies before decrypting. | `src/securechat/crypto/hybrid.py`, `src/securechat/crypto/signing.py`, `src/securechat/protocol/envelope.py`, `src/securechat/inbox.py` | `tests/test_hybrid.py::test_tampered_ciphertext_fields_fail`, `tests/test_hybrid.py::test_tampered_or_swapped_aad_fields_fail`, `tests/test_signing.py::test_tampering_any_signed_field_fails`, `results/attacks/a-tampering.log` | implemented |
| Replay or reordering of accepted messages | Strictly increasing per-sender counter, bounded seen message-ID set and ±5 minute timestamp window; replay state persists across restarts; gaps are allowed so lost messages do not block, but duplicate IDs and lower/equal counters are rejected. | `src/securechat/replay.py`, `src/securechat/inbox.py`, `src/securechat/protocol/envelope.py` | `tests/test_replay.py::test_exact_replay_is_rejected`, `tests/test_replay.py::test_out_of_order_message_is_rejected`, `tests/test_replay.py::test_timestamp_outside_window_is_rejected`, `tests/test_inbox.py::test_inbox_restart_still_rejects_old_message`, `results/attacks/c-replay.log` | implemented |
| Key substitution by server or network | SHA-256 fingerprint over username and both public keys; TOFU pins the first-seen key IDs and fingerprint and hard-fails on change; send aborts before unlock, encryption or network. Caveat: pinning/repinning works through the TOFU API, but the CLI `fingerprint` command is still a stub, so normal CLI cannot display, verify or set a pin yet. | `src/securechat/fingerprints.py`, `src/securechat/tofu.py`, `src/securechat/key_exchange.py`, `src/securechat/server/keys.py`, `src/securechat/cli.py` | `tests/test_fingerprints.py::test_fingerprint_is_deterministic_and_covers_both_keys_and_identity`, `tests/test_tofu.py::test_mismatch_rejects_key_substitution_without_overwriting`, `tests/test_tofu.py::test_explicit_repin_replaces_pin_and_rejects_old_keys`, `results/attacks/b-key-substitution.log` | partial |
| Impersonation / forged sender | Ed25519 envelope signature verified against the TOFU-pinned sender key; recipient rejects unpinned sender, wrong key or mismatched sender key ID; relay always sets `from` from the authenticated WebSocket user; key publication requires Bearer authentication. Requires a pinned sender key (see key-substitution row). | `src/securechat/crypto/signing.py`, `src/securechat/tofu.py`, `src/securechat/inbox.py`, `src/securechat/server/relay.py`, `src/securechat/server/auth.py`, `src/securechat/server/keys.py` | `tests/test_signing.py::test_wrong_sender_public_key_fails`, `tests/server/test_relay.py::test_sender_cannot_spoof_from`, `tests/test_inbox.py::test_inbox_rejects_message_signed_by_different_key`, `tests/test_inbox.py::test_inbox_rejects_unpinned_sender_as_unknown_key` | implemented |
| Stolen-device keystore (offline private-key theft) | Private RSA and Ed25519 keys sealed with AES-256-GCM under a passphrase-derived Argon2id key (fresh salt/nonce, metadata-bound AAD); wrong passphrase or tampering fails closed. Caveat: weak passphrases remain offline-guessable, and the separate local session-token file is not encrypted by this control. | `src/securechat/keystore.py` | `tests/test_keystore.py::test_generate_and_unlock_round_trip`, `tests/test_keystore.py::test_wrong_passphrase_rejected`, `tests/test_keystore.py::test_tampered_ciphertext_nonce_and_tag_rejected` | implemented |
| Password brute force / account takeover | Argon2id password hashing with a per-hash random salt (default t=3, m=64 MiB, p=4), dummy verification for unknown users and transparent rehash when parameters change. No rate limiting or account lockout is enforced, so online guessing of weak passwords is unbounded. | `src/securechat/server/security.py`, `src/securechat/server/auth.py`, `src/securechat/server/db.py` | `tests/server/test_auth.py::test_password_hash_is_argon2id_with_per_user_salt`, `tests/server/test_auth.py::test_wrong_password_and_unknown_user_give_the_same_error`, `tests/server/test_auth.py::test_login_rehashes_when_parameters_change` (no lockout test) | partial |
| Server database theft | Server stores only Argon2id password hashes (never passwords), SHA-256 hashes of random 256-bit session tokens, usernames and public keys; relay persists no messages and the schema has no plaintext columns. Usernames, public keys and metadata remain visible. | `src/securechat/server/security.py`, `src/securechat/server/auth.py`, `src/securechat/server/db.py`, `src/securechat/server/relay.py` | `tests/server/test_auth.py::test_register_success_stores_only_the_hash`, `tests/server/test_auth.py::test_login_success_returns_token_stored_hashed`, `tests/server/test_auth.py::test_session_tokens_are_random_and_hashed`, `tests/server/test_skeleton.py::test_no_plaintext_columns`, `tests/server/test_relay.py::test_relay_stores_nothing_and_never_sees_plaintext`, `results/attacks/d-server-visibility.log` | implemented |
| Forged or tampered messages burning replay counters | Recipient validates envelope shape, recipient/key IDs, TOFU pin, Ed25519 signature and AEAD decryption before calling `ReplayGuard.accept`; rejected messages raise without changing the persisted counter/message-ID state. | `src/securechat/inbox.py`, `src/securechat/replay.py`, `src/securechat/crypto/signing.py`, `src/securechat/crypto/hybrid.py` | `tests/test_inbox.py::test_inbox_tampered_ciphertext_rejected_without_replay_state_update`, `tests/test_replay.py::test_rejected_message_does_not_change_state`, `results/attacks/a-tampering.log` | implemented |
| Transport interception of credentials, tokens or metadata | None: no TLS is configured in the server or client; the server listens on plain HTTP/WebSocket and local test/evidence runs use `http://127.0.0.1:<port>`. End-to-end encryption protects message contents only. | `src/securechat/server/__main__.py`, `src/securechat/client.py`, `src/securechat/server/config.py` | No TLS test (feature absent); `tests/test_inbox_e2e.py` and `scripts/run_attacks.py` use `http://127.0.0.1:<port>` | not implemented |
| Metadata observation by server | None: relay sees authenticated sender, recipient, timing and approximate envelope size; no padding, cover traffic or sealed-sender mechanism. | `src/securechat/server/relay.py`, `src/securechat/client.py` | `results/attacks/d-server-visibility.log` (`server-activity-observed: yes`) | not implemented |

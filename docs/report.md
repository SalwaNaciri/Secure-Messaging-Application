# Secure Messaging Application (P2)

## Design, Implementation and Adversarial Evaluation of an End-to-End Encrypted Chat Prototype

**Course:** Cybersecurity — Master Big Data & Cloud Computing (BD2C), FSAC, Université Hassan II Casablanca  
**Instructor:** Meryem Janati Idrissi  
**Team:** Salwa Naciri, Chaimaa Fadil  
**Date:** 25 December 2026

---

## 1. Abstract

This report presents the design, implementation and adversarial evaluation of a two-party end-to-end encrypted (E2EE) messaging prototype. The system separates a command-line client, which owns long-term RSA-3072 and Ed25519 keys and performs all cryptographic operations, from a FastAPI and WebSocket relay server that authenticates users, publishes public keys and forwards opaque message envelopes. Confidentiality and integrity rely on hybrid encryption: each message uses a fresh AES-256-GCM key and nonce, the AES key is wrapped for the recipient with RSA-OAEP-SHA256, and five header fields are authenticated as additional data. Authenticity comes from an Ed25519 signature over a canonical JSON envelope. Public-key substitution is addressed with SHA-256 fingerprints covering both public keys and a persistent trust-on-first-use (TOFU) store, while a recipient-side replay guard enforces unique message identifiers, strictly increasing per-sender counters and a timestamp window. Account passwords are hashed with Argon2id, session tokens are stored only as SHA-256 hashes, and private keys are sealed locally with AES-256-GCM under an Argon2id-derived key.

Four synthetic attack scenarios were executed against the implementation and recorded in `results/attacks/`: envelope tampering, server-side public-key substitution, replay and reordering, and server visibility. All four scenarios produced their expected observations: tampered envelopes were rejected with `bad-signature`, substituted keys were rejected with `tofu-mismatch` before encryption or transmission, replay and stale messages were rejected without changing persisted replay state, and scanning the server database files, logs and raw WebSocket frames found no message canary or plaintext. At the documented snapshot, CI `lint-and-test` passed on open pull requests #63–#68; the test suites collect 224 tests on `develop`, 362 on the attack-evidence branch, and 233 on the login-lockout branch. The evaluation is deliberately bounded: the prototype has no TLS, offline delivery queue, session-revocation endpoint, forward secrecy, metadata protection, Docker-isolated lab or packet capture. The report distinguishes these gaps from implemented controls and does not claim production readiness.

**Keywords:** end-to-end encryption, threat model, hybrid encryption, TOFU, replay protection, secure messaging, security evaluation

---

## 2. Introduction and Problem Statement

### 2.1 Context and problem

Messaging applications carry sensitive personal, professional and financial information through infrastructure that users do not control. A relay server must route messages and manage accounts, yet a curious operator, a compromised server or an active network attacker must not be able to read message contents, silently alter them or impersonate a participant. In ordinary client-server applications, transport encryption such as TLS protects data in transit but terminates at the server; it therefore does not protect message confidentiality or integrity against the server itself.

End-to-end encryption moves the confidentiality and integrity boundary to the communicating clients. The engineering problem is to combine standard cryptographic primitives with a precise message format, key distribution and verification, local key protection, and explicit rejection behavior so that failures are detectable and fail closed. Achieving this in a small academic prototype also requires being explicit about what is *not* protected: metadata, compromised endpoints, availability and long-term key compromise remain important limitations.

### 2.2 Objectives and contributions

The project objectives were to:

1. define a threat model that identifies assets, adversaries, trust boundaries and assumptions;
2. specify a protocol and wire envelope that bind identity and ordering metadata to cryptographic protections;
3. implement the protocol using vetted libraries (`cryptography` and `argon2-cffi`) rather than custom cryptographic primitives;
4. protect long-term private keys at rest on the client device;
5. verify protocol behavior through automated tests and four synthetic attack scenarios; and
6. report limitations and evidence honestly and reproducibly.

The resulting contributions are: a documented threat model and cryptographic parameter record; a protocol specification with sequence diagrams; a Python 3.11 implementation covering keystore management, hybrid encryption, canonical envelopes, Ed25519 signing, fingerprints/TOFU, recipient-side replay protection, server authentication and WebSocket relay, and CLI send/inbox flows; a SHA-256-manifested attack evidence package; and an explicit account of branch integration gaps and security limitations.

### 2.3 Scope and evidence basis

The prototype supports two-party text messaging between synthetic users; it does not implement group messaging, multi-device synchronization, offline delivery or a production PKI. This report is based only on repository artifacts: `README.md`, `docs/`, `src/`, `tests/`, `results/attacks/`, the manifest, and GitHub Actions CI results. No latency or throughput measurements are reported because no benchmark study was performed.

Several deliverables were still open pull requests when this report was written. The integrated `develop` branch at commit `73f22f8` contains the core cryptographic, client and server modules. The attack evidence and extended client integration are on `origin/m4/a1-attack-evidence` (PR #66, built on PR #64), fingerprint CLI support is on PR #63, final documentation is on PR #65, the refined threat model is on PR #67, and login lockout is on PR #68. Unless stated otherwise, this report describes the implementation present in that repository snapshot and clearly marks controls that are not yet on `develop`. This distinction matters because a feature existing in a reviewed branch is not the same as a feature merged into the integration branch.

---

## 3. Related Work

Secure messaging has been studied as a system-level problem rather than as a single encryption algorithm. Unger et al. [1] survey secure messaging designs and show that confidentiality, authenticity, key verification, replay resistance, forward secrecy and usability interact; a protocol can satisfy one property while weakening another. Their systematization motivates our explicit threat model and the separation between message encryption, sender authentication, public-key verification and replay handling.

The Signal protocol and its Double Ratchet [2], [3] represent the strongest widely deployed design point for forward secrecy and post-compromise security. The Double Ratchet derives fresh symmetric keys from an X25519 Diffie-Hellman ratchet and updates them after each message; compromising long-term keys therefore does not trivially expose past or future messages. Our prototype deliberately uses a simpler construction: a fresh AES-256-GCM key is wrapped with the recipient's static RSA-3072 public key. This provides confidentiality against the relay and passive network attackers and integrity per message, but it does not provide forward secrecy. The comparison is useful precisely because it exposes the security cost of our scope choice.

TLS 1.3 [4] supplies authenticated transport encryption between client and server, including forward secrecy and protection against downgrade attacks. TLS and E2EE solve different problems: TLS protects credentials, tokens, metadata and envelopes in transit, whereas E2EE protects message contents even after honest-but-curious or compromised server processing. The prototype currently lacks TLS, so its transport boundary is loopback only; Section 8 discusses the consequences.

Trust-on-first-use (TOFU) was popularized by SSH host-key verification [5], [6] and studied more broadly by Wendlandt et al. [7]. TOFU reduces the key-distribution problem to detecting a *change* from a previously trusted key, but it remains vulnerable to an attacker who is present on first contact. Our design uses the same principle for a user's pair of public keys: the client pins both key identifiers and a combined fingerprint, and rejects a later mismatch until an explicit out-of-band reset. The fingerprint hashes the username and both keys, so substituting either the RSA encryption key or the Ed25519 signing key changes the pin.

The implementation relies on standardized primitives: AES-GCM authenticated encryption [8], RSA-OAEP [9], Ed25519 signatures [10], and Argon2id password and key derivation hashing [11]. Using vetted implementations of these standards avoids designing custom primitives, but it does not eliminate protocol-level risks such as nonce reuse, ambiguous serialization, missing context binding, replay or weak key verification. Those risks are addressed by binding header fields into both authenticated data and the signed canonical envelope, and by defining strict validation rules.

---

## 4. Threat Model Summary

### 4.1 Assets and adversaries

The protected assets are message contents; the users' RSA decryption and Ed25519 signing private keys; account passwords and keystore passphrases; the binding between a username and their published public keys; session tokens; and, to a lesser extent, metadata such as participants, timing and approximate envelope size.

The model considers a passive network eavesdropper; an active network attacker or man-in-the-middle who can intercept, modify, drop, replay and reorder traffic; a curious or compromised relay server that can read its database, substitute published public keys and manipulate delivery; a thief who obtains a user's encrypted keystore; and a malicious authenticated user who attempts impersonation or replay. Denial of service, group messaging and runtime compromise of a client or server host are outside the protection claims.

### 4.2 Trust boundaries and assumptions

The client device is trusted while running, but its on-disk keystore is encrypted and unlocked only with the user's passphrase. The relay server is trusted only for availability and account authentication; it is *not* trusted for confidentiality, integrity or user-to-key binding. The network is untrusted. A user must verify a peer's fingerprint out of band before relying on first-use pinning, and must re-verify out of band before resetting a changed pin.

The design assumes that the vetted libraries are correct, the operating system random generator is sound, runtime endpoints are not compromised, and client clocks are approximately synchronized. Replay timestamps are accepted only within a ±300,000 ms window by default. Because TLS is not implemented, the current prototype is safe only on loopback or a trusted local network; this is a deployment assumption, not a defensive control.

### 4.3 Threat-to-control mapping

| Threat | Implemented control | Evidence or test | Status |
|---|---|---|---|
| Eavesdropping on message contents | Per-message AES-256-GCM key and nonce; key wrapped with recipient RSA-3072 OAEP-SHA256; relay stores and logs no plaintext | `tests/test_hybrid.py`, `tests/test_inbox_e2e.py`, `results/attacks/d-server-visibility.log` | Implemented |
| Tampering or redirection of ciphertext/header | AES-GCM AAD binds sender, recipient, message ID, counter and timestamp; Ed25519 signs every envelope field except `signature` | `tests/test_hybrid.py`, `tests/test_signing.py`, `results/attacks/a-tampering.log` | Implemented |
| Replay, reordering and stale delivery | Recipient-side `ReplayGuard`: unique message ID, strictly increasing per-sender counter, ±5-minute timestamp window, atomic persistence across restarts | `tests/test_replay.py`, `tests/test_inbox.py`, `results/attacks/c-replay.log` | Implemented |
| Server public-key substitution | SHA-256 fingerprint over username and both public keys; persistent TOFU pin; mismatch hard-fails before encrypting or sending | `tests/test_fingerprints.py`, `tests/test_tofu.py`, `tests/test_attack_script.py`, `results/attacks/b-key-substitution.log` | Implemented in modules and evidence; CLI fingerprint command is on PR #63 and remains a stub on the PR #66 evidence branch |
| Impersonation and forged sender | Ed25519 verification against the TOFU-pinned sender key; relay sets `from` from the authenticated session | `tests/test_signing.py`, `tests/test_inbox.py`, `tests/server/test_relay.py` | Implemented |
| Offline theft of private keys | RSA and Ed25519 private keys sealed with AES-256-GCM under an Argon2id-derived key with fresh salt and nonce | `tests/test_keystore.py` | Implemented |
| Password theft / online guessing | Argon2id password hashes with per-user salt; dummy verification for unknown users; login lockout after repeated failures on PR #68 | `tests/server/test_auth.py` | Partial: Argon2id and dummy verification are on `develop`; lockout is implemented on PR #68 but not merged; no general request-rate limiter is present |
| Server database theft | Server stores password hashes, SHA-256 token hashes, usernames and public keys, not passwords, raw tokens or plaintext | `tests/server/test_auth.py`, `tests/server/test_skeleton.py`, `results/attacks/d-server-visibility.log` | Implemented |
| Transport interception of credentials, tokens or metadata | None: no TLS is configured; local runs use plain HTTP/WebSocket on `127.0.0.1` | No TLS test; attack runner uses loopback HTTP/WebSocket | Not implemented |
| Metadata observation | None: the relay sees sender, recipient, timing and approximate envelope size; there is no padding or sealed-sender layer | `results/attacks/d-server-visibility.log` (`server-activity-observed: yes`) | Not implemented |
| Forward secrecy | None: fresh message keys are wrapped with long-term RSA keys; compromise of a static private key exposes previously recorded envelopes | No ratchet implementation | Not implemented |

The threat model also records deliberate scope limitations: no offline message queue, no session-revocation endpoint (sessions expire by TTL and a `revoked_at` column is honoured, but no API revokes them), no compromised-endpoint protection, no Docker network-isolated lab and no Wireshark packet capture. The evidence is produced by an in-process loopback runner, so it demonstrates protocol rejection behavior rather than real-network isolation. Additionally, validation of an Ed25519 public key accepts any 32-byte value, meaning the server cannot distinguish a 32-byte private seed from a public key; and FastAPI's default HTTP 422 validation errors echo submitted input unless explicitly redacted. These limitations are analysed further in Section 8.

---

## 5. Methodology and Protocol Design

### 5.1 Threat-driven methodology

The project followed a specification-first, test-and-evidence workflow: define assets and adversaries in the threat model, record cryptographic choices in ADR 0001, specify the envelope and protocol, implement only with vetted libraries, cover each rejection condition with tests, and finally attack the prototype in four synthetic scenarios. The design is governed by four rules:

1. **The relay is trusted only for availability.** It authenticates accounts, stores public keys and forwards opaque envelopes; it never receives private keys or plaintext and does not perform recipient-side verification.
2. **Every security-relevant field is cryptographically bound.** Identity and ordering metadata are covered by both AEAD additional authenticated data and the sender's signature, preventing context confusion and redirection.
3. **Parsing and verification fail closed.** Strict schemas, canonical encodings, explicit error types and a fixed receive order ensure malformed, tampered or replayed input never releases plaintext or advances state.
4. **Only vetted cryptographic primitives are used.** The implementation calls `cryptography` and `argon2-cffi`; no custom cipher, signature scheme or hash function is defined.

### 5.2 Envelope, cryptographic parameters and binding

A wire envelope has exactly 13 fields: `version` (exactly `1`), `sender_id`, `recipient_id`, `message_id` (canonical lowercase UUIDv4), `counter` (integer from `0` to `2^63 - 1`), `timestamp` (Unix epoch milliseconds, `1` to `2^53 - 1`), `nonce` (12 bytes), `wrapped_key` (384 bytes), `ciphertext` (zero or more bytes), `tag` (16 bytes), `signature` (64 bytes), `sender_key_id` and `recipient_key_id` (64 lowercase hex characters). Binary fields use canonical unpadded base64url. Canonical JSON sorts object keys, removes insignificant whitespace, uses UTF-8 without BOM or trailing newline, and serializes integers in base 10 without booleans masquerading as integers. Strict parsing rejects duplicate keys, missing or extra fields, wrong JSON types, non-canonical base64url and invalid identifiers.

The cryptographic design is summarized by ADR 0001:

| Element | Choice | Byte-level binding |
|---|---|---|
| Message encryption | AES-256-GCM with a fresh random 256-bit key and fresh 96-bit nonce per message, generated with `secrets`/OS randomness | AAD is canonical JSON of the five fields `sender_id`, `recipient_id`, `message_id`, `counter` and `timestamp` |
| Key wrapping | RSA-3072 with OAEP (SHA-256, MGF1-SHA256), wrapping the per-message AES key for the recipient | Wrapped key is carried in `wrapped_key`; key ID is SHA-256 of the DER SubjectPublicKeyInfo |
| Sender authentication | Ed25519 signature generated over canonical signing bytes | Signature covers every envelope field except `signature`, including ciphertext, nonce, wrapped key, both key IDs and all five AAD fields |
| Fingerprint / TOFU | SHA-256 over canonical JSON containing a domain label, schema version, username and both public keys/key IDs | Pin records the fingerprint and both key IDs; either key changing invalidates the match |
| Password and keystore hashing | Argon2id (`argon2-cffi`); defaults `t=3`, `m=64 MiB`, `p=4`, random 16-byte salt, 32-byte output | Server stores only the Argon2id password hash; client keystore stores the encrypted private keys and KDF parameters, never the passphrase or plaintext private keys |

Key IDs are `hex(SHA-256(DER(SubjectPublicKeyInfo)))`. The human-verifiable fingerprint is SHA-256 over a domain-separated canonical JSON document containing the username and both the RSA and Ed25519 public keys and key IDs. Hashing both keys and the identity in one structured, labelled document prevents a server from substituting the signing key while leaving the encryption key unchanged, or from moving a key pair to another username.

### 5.3 Protocol flows

**Registration, login and key publication.** `POST /register` validates a username (`^[a-z0-9_]{3,32}$`) and a 12–1024-character password, hashes the password with Argon2id and returns `201`; duplicate usernames return `409`. `POST /login` verifies the password and returns a 256-bit random bearer token with an expiry (default TTL 3600 seconds). Unknown usernames are verified against a dummy Argon2id hash and wrong credentials receive the same `401 invalid username or password` message. Only the SHA-256 hash of the token is stored. `PUT /keys` requires the bearer token and validates that the RSA key is a PEM SubjectPublicKeyInfo RSA-3072 key and the Ed25519 key is 32 raw bytes; valid keys are upserted. `GET /keys/{username}` is unauthenticated and returns the stored keys, or `404`. The server does not compute fingerprints, which keeps the trust decision on the client.

**Sending.** The sender validates the recipient's fetched key bundle, checks it against the local TOFU pin, allocates the next persisted per-conversation counter, encrypts the plaintext, constructs the 13-field envelope and signs it. It then opens `/ws`, sends `{"type":"auth","token":...}` within 10 seconds, waits for `ready`, and sends a `send` frame containing the opaque envelope. The relay checks only frame shape, recipient existence, session validity and the 64 KiB default maximum; it forwards the envelope unchanged and sets `from` from the authenticated session, never from client input. A sender receives an `ack` when at least one recipient connection is online, otherwise `recipient_offline`; other errors include `unknown_recipient`, `invalid_message` and `too_large`.

**Receiving.** The recipient applies checks in a fixed order: (1) strict envelope parse and recipient/key-ID checks; (2) sender key lookup, validation and TOFU check; (3) Ed25519 verification over canonical signing bytes; (4) RSA-OAEP unwrap and AES-256-GCM decryption with canonical AAD; (5) `ReplayGuard.accept(envelope)`; and only then (6) display. A failure at any earlier stage returns a safe rejection code and discards the envelope without releasing plaintext or mutating replay state. A key mismatch or invalid signature does not advance counters; a failed AEAD authentication never returns plaintext. The protocol specification includes sequence diagrams for registration/login/key publication, sending, and receiving/verification in `docs/protocol-spec.md`.

**Replay and ordering.** `ReplayGuard` rejects a previously accepted `message_id` (`duplicate_message_id`), a counter not strictly greater than the last accepted counter from the same sender (`counter_not_increasing`), a timestamp older than `now - 300,000 ms` (`timestamp_too_old`), and a timestamp more than `300,000 ms` in the future (`timestamp_in_future`). Gaps in counters are allowed so a lost message does not block a conversation; counters are tracked per sender. The recent message-ID set is bounded at 10,000 entries by default. With `state_path`, the guard writes state atomically (temporary file then rename), and a corrupt or unknown-version state file raises `ReplayStateError` instead of silently resetting. Outbound counters are independently persisted before a send, preventing reuse across client restarts.

### 5.4 Account and local-secret handling

Passwords are hashed with Argon2id using a per-hash random salt; verification uses a dummy hash when the username is absent, making unknown-user and wrong-password paths similar in shape and response. Session tokens are random 256-bit values; only their SHA-256 hashes are stored server-side. On PR #68 (not yet merged at this snapshot), login lockout is configurable with environment variables `SECURECHAT_LOGIN_MAX_FAILURES` (default 5) and `SECURECHAT_LOGIN_LOCKOUT_SECONDS` (default 900), and unknown, wrong or locked logins return the same generic `401` message. General request-rate limiting is still absent.

Long-term key pairs are generated on the client: RSA-3072 (public exponent 65537) for decryption/key unwrapping and Ed25519 for signing. Private keys are sealed at rest with AES-256-GCM using a 256-bit key derived by Argon2id from the user's passphrase with a random 16-byte salt and nonce; wrong passphrases and tampered ciphertext/nonce/tag records are rejected. Passphrases are read interactively with `getpass` and are never command-line arguments or logged. The local session store keeps bearer tokens in a separate per-user JSON file and does not encrypt that file with the keystore key; this is recorded as a residual risk rather than claimed as protected by the keystore.

### 5.5 Design trade-offs

Static RSA key wrapping plus per-message AES-GCM avoids the performance and message-size problems of encrypting arbitrary text directly with RSA, and allows a sender to encrypt without an interactive key exchange. The price is the absence of forward secrecy: a later compromise of the recipient's long-term RSA private key decrypts previously recorded envelopes. Decoupling the signing key (Ed25519) from the encryption key (RSA) makes compromise/rotation requirements clearer, but it also means fingerprints must cover both keys, which our TOFU record does. TOFU detects key substitution after the first successful pin, yet it cannot authenticate the very first contact without an out-of-band check. Finally, keeping signatures and replay checks on the recipient makes the relay simple and untrusted, but means the server cannot filter forged or replayed envelopes itself. These choices are consistent with the educational scope and are stated as limitations rather than hidden assumptions.

---

## 6. Implementation

### 6.1 Module organization

The implementation is a Python 3.11 package under `src/securechat/`, with tests under `tests/`, evidence scripts under `scripts/`, and documentation under `docs/`.

| Layer | Files | Responsibility |
|---|---|---|
| Protocol and cryptography | `protocol/envelope.py`, `crypto/hybrid.py`, `crypto/signing.py` | 13-field envelope model, strict JSON/base64url validation, canonical signing/AAD bytes, hybrid encryption/decryption, Ed25519 signing/verification |
| Identity and trust | `keystore.py`, `fingerprints.py`, `tofu.py`, `key_exchange.py` | Local key generation and encrypted keystore, `PeerPublicKeys`, deterministic fingerprints, persistent TOFU pins, server key payload conversion/validation |
| Client flow | `client.py`, `session.py`, `counters.py`, `sending.py`, `inbox.py`, `replay.py`, `cli.py` | HTTP/WebSocket API client, session store, persisted outbound counters, envelope assembly, verified inbox, replay guard, CLI commands |
| Server | `server/app.py`, `auth.py`, `keys.py`, `relay.py`, `db.py`, `security.py`, `config.py`, `__main__.py` | FastAPI application, Argon2id auth and sessions, key directory, opaque WebSocket relay, SQLite schema, configuration |
| Evidence and checks | `scripts/run_attacks.py`, `scripts/verify_manifest.py`, `tests/`, `results/attacks/`, `results/manifest.sha256` | Attack runner, SHA-256 manifest verifier, automated tests, sanitized logs and manifest |

The CLI exposes `init`, `identity`, `register`, `login`, `send` and `inbox` on the client-integration branch (PR #64 and its PR #66 continuation), plus `fingerprint` on the parallel PR #63. On the evidence branch the `fingerprint` command is still a stub; key verification is exercised through the fingerprint/TOFU modules and the attack runner. Registration logs in and publishes keys; sending requires a valid session and a pinned contact; inbox verifies/decrypts incoming frames and prints plaintext only after all checks pass. The server stores `users`, `public_keys`, `sessions` and an unused `message_queue` table in SQLite. The relay enforces a 64 KiB default frame limit, a 10-second authentication timeout, and rechecks the session on each frame, closing with code `4401` when a session expires or is unauthorized. `message_queue` exists only as schema; no offline delivery logic is implemented.

### 6.2 Tests and verification strategy

Tests use synthetic usernames and temporary keystores, databases and replay state; no real credentials or private keys are committed. Suites cover canonicalization and malformed envelopes (`test_envelope.py`), hybrid encryption and AAD tampering (`test_hybrid.py`), Ed25519 signing (`test_signing.py`), keystore encryption and passphrase failure (`test_keystore.py`), fingerprints and TOFU (`test_fingerprints.py`, `test_tofu.py`), replay/ordering and persistence (`test_replay.py`), CLI behavior (`test_cli.py`, `test_send_cli.py`, `test_fingerprint_cli.py`), client/API integration (`test_client.py`, `test_sending.py`, `test_inbox.py`, `test_inbox_e2e.py`, `test_session.py`, `test_counters.py`, `test_key_exchange.py`, `test_auth_cli.py`), server auth/keys/relay/database (`tests/server/`), and the attack runner (`test_attack_script.py`).

Test collection on the repository snapshots gave the following totals. They are *not* additive, because the branches share inherited tests and were created from different points in the history:

| Snapshot / branch | Scope | Tests collected | CI `lint-and-test` |
|---|---|---|---|
| `develop` at `73f22f8` | Merged baseline; 224 tests pass locally on this report branch | 224 | Successful on merged PR #62 |
| PR #68 `m2/a1-login-lockout` | `develop` plus configurable login lockout and 9 tests | 233 | Successful |
| PR #66 `m4/a1-attack-evidence` | Client integration from PR #64 plus attack runner/evidence and tests | 362 | Successful |
| PR #63 `m3/a2-fingerprint-cli` | Fingerprint/TOFU CLI on an older base | 192 | Successful |
| PR #65 / PR #67 | Protocol/AI-usage docs; refined threat model | Documentation changes | Successful on each PR |

### 6.3 CI and repository workflow

`.github/workflows/ci.yml` runs on pushes to `main` and `develop` and on every pull request. On `ubuntu-latest` with Python 3.11 it installs the project with development dependencies (`pip install -e ".[dev]"`), runs `ruff check .`, `ruff format --check .` and `pytest`; the pytest wrapper exits successfully on exit code 5 only to tolerate the initial no-tests stage of the project. The repository also includes `.pre-commit-config.yaml` with whitespace/EOF/YAML/large-file checks, Ruff hooks and a `gitleaks` hook for local secret scanning; the GitHub Actions workflow itself runs linting, formatting and tests rather than invoking pre-commit.

The team workflow in `CONTRIBUTING.md` uses one issue per branch, branch names of the form `m<phase>/<owner><issue>-<slug>`, Conventional Commit messages, explicit file staging, no committed secrets or private keys, review by the other member, required green CI and approval before merge, merge commits only (no squash), branch deletion after merge, and a `develop` to `main` merge at milestone boundaries. The repository provides `.env.example` for configuration without secrets. All open feature PRs #63–#68 had successful `lint-and-test` checks at the time of writing; they were not merged into `develop`, which is why this report distinguishes the integrated baseline from the reviewed branches.

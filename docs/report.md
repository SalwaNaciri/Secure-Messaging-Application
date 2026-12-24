# Secure Messaging Application (P2)

## Design, Implementation and Adversarial Evaluation of an End-to-End Encrypted Chat Prototype

**Course:** Cybersecurity — Master Big Data & Cloud Computing (BD2C), FSAC, Université Hassan II Casablanca  
**Instructor:** Meryem Janati Idrissi  
**Team:** Salwa Naciri, Chaimaa Fadil  
**Date:** 25 December 2026

---

## 1. Abstract

This report presents the design, implementation and adversarial evaluation of a two-party end-to-end encrypted (E2EE) messaging prototype. The system separates a command-line client, which owns long-term RSA-3072 and Ed25519 keys and performs all cryptographic operations, from a FastAPI and WebSocket relay server that authenticates users, publishes public keys and forwards opaque message envelopes. Confidentiality and integrity rely on hybrid encryption: each message uses a fresh AES-256-GCM key and nonce, the AES key is wrapped for the recipient with RSA-OAEP-SHA256, and five header fields are authenticated as additional data. Authenticity comes from an Ed25519 signature over a canonical JSON envelope. Public-key substitution is addressed with SHA-256 fingerprints covering both public keys and a persistent trust-on-first-use (TOFU) store, while a recipient-side replay guard enforces unique message identifiers, strictly increasing per-sender counters and a timestamp window. Account passwords are hashed with Argon2id, session tokens are stored only as SHA-256 hashes, and private keys are sealed locally with AES-256-GCM under an Argon2id-derived key.

Four synthetic attack scenarios were executed against the implementation and recorded in `results/attacks/`: envelope tampering, server-side public-key substitution, replay and reordering, and server visibility. All four scenarios produced their expected observations: tampered envelopes were rejected with `bad-signature`, substituted keys were rejected with `tofu-mismatch` before encryption or transmission, replay and stale messages were rejected without changing persisted replay state, and scanning the server database files, logs and raw WebSocket frames found no message canary or plaintext. The reviewed pull requests #63–#68 passed CI `lint-and-test`; this report describes the final integrated state at tag `v1.0`, after PRs #63–#69 are merged into `develop`. Test collection across the reviewed snapshots was 224 tests on the pre-integration `develop`, 362 on the attack-evidence branch, and 233 on the login-lockout branch. The evaluation is deliberately bounded: the prototype has no TLS, offline delivery queue, session-revocation endpoint, forward secrecy, metadata protection, Docker-isolated lab or packet capture. The report distinguishes these gaps from implemented controls and does not claim production readiness.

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

Several deliverables were developed in pull requests before final integration. This report describes the final integrated state of the repository at tag `v1.0`, after PRs #63, #64, #65, #66, #67, #68 and #69 are merged into `develop`. The integrated baseline contains the core cryptographic, client and server modules, client send/inbox integration and attack evidence (PR #64 and PR #66), fingerprint CLI support (PR #63), the protocol specification and AI-usage declaration (PR #65), the refined threat model (PR #67), login lockout (PR #68), and this report (PR #69). Branch-snapshot test counts in Section 6.2 are retained as review evidence; they are not additive because the PRs share inherited tests.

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
| Eavesdropping on message contents | Per-message AES-256-GCM key and nonce; key wrapped with recipient RSA-3072 OAEP-SHA256; relay stores and logs no plaintext | `tests/test_hybrid.py`; `tests/test_inbox_e2e.py` (PR #64); `results/attacks/d-server-visibility.log` (PR #66) | Implemented |
| Tampering or redirection of ciphertext/header | AES-GCM AAD binds sender, recipient, message ID, counter and timestamp; Ed25519 signs every envelope field except `signature` | `tests/test_hybrid.py`, `tests/test_signing.py`; `results/attacks/a-tampering.log` (PR #66) | Implemented |
| Replay, reordering and stale delivery | Recipient-side `ReplayGuard`: unique message ID, strictly increasing per-sender counter, ±5-minute timestamp window, atomic persistence across restarts | `tests/test_replay.py`; `tests/test_inbox.py` (PR #64); `results/attacks/c-replay.log` (PR #66) | Implemented |
| Server public-key substitution | SHA-256 fingerprint over username and both public keys; persistent TOFU pin; mismatch hard-fails before encrypting or sending | `tests/test_fingerprints.py`, `tests/test_tofu.py`; `tests/test_attack_script.py` and `results/attacks/b-key-substitution.log` (PR #66) | Implemented in modules and evidence; CLI fingerprint command is brought by PR #63 |
| Impersonation and forged sender | Ed25519 verification against the TOFU-pinned sender key; relay sets `from` from the authenticated session | `tests/test_signing.py`; `tests/test_inbox.py` (PR #64); `tests/server/test_relay.py` | Implemented |
| Offline theft of private keys | RSA and Ed25519 private keys sealed with AES-256-GCM under an Argon2id-derived key with fresh salt and nonce | `tests/test_keystore.py` | Implemented |
| Password theft / online guessing | Argon2id password hashes with per-user salt; dummy verification for unknown users; login lockout after repeated failures (PR #68) | `tests/server/test_auth.py` (lockout tests in PR #68) | Partial: Argon2id hashes, dummy verification and login lockout (PR #68) are implemented; no general request-rate limiter is present |
| Server database theft | Server stores password hashes, SHA-256 token hashes, usernames and public keys, not passwords, raw tokens or plaintext | `tests/server/test_auth.py`, `tests/server/test_skeleton.py`; `results/attacks/d-server-visibility.log` (PR #66) | Implemented |
| Transport interception of credentials, tokens or metadata | None: no TLS is configured; both client and server use plain HTTP/WebSocket (default `http://127.0.0.1:8443`) | No TLS test; attack runner uses loopback HTTP/WebSocket | Not implemented |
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

Passwords are hashed with Argon2id using a per-hash random salt; verification uses a dummy hash when the username is absent, making unknown-user and wrong-password paths similar in shape and response. Session tokens are random 256-bit values; only their SHA-256 hashes are stored server-side. Login lockout (PR #68) is configurable with environment variables `SECURECHAT_LOGIN_MAX_FAILURES` (default 5) and `SECURECHAT_LOGIN_LOCKOUT_SECONDS` (default 900), and unknown, wrong or locked logins return the same generic `401` message. General request-rate limiting is still absent.

Long-term key pairs are generated on the client: RSA-3072 (public exponent 65537) for decryption/key unwrapping and Ed25519 for signing. Private keys are sealed at rest with AES-256-GCM using a 256-bit key derived by Argon2id from the user's passphrase with a random 16-byte salt and 12-byte nonce; wrong passphrases and tampered ciphertext/nonce/tag records are rejected. Passphrases are read interactively with `getpass` and are never command-line arguments or logged. The local session store keeps bearer tokens in a separate per-user JSON file and does not encrypt that file with the keystore key; this is recorded as a residual risk rather than claimed as protected by the keystore.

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

The CLI exposes `init`, `identity`, `fingerprint`, `register`, `login`, `send` and `inbox`; client send/inbox integration is brought by PR #64 and its PR #66 continuation, and fingerprint CLI support by PR #63. Registration logs in and publishes keys; sending requires a valid session and a pinned contact; inbox verifies/decrypts incoming frames and prints plaintext only after all checks pass. The server stores `users`, `public_keys`, `sessions` and an unused `message_queue` table in SQLite. The relay enforces a 64 KiB default frame limit, a 10-second authentication timeout, and rechecks the session on each frame, closing with code `4401` when a session expires or is unauthorized. `message_queue` exists only as schema; no offline delivery logic is implemented.

### 6.2 Tests and verification strategy

Tests use synthetic usernames and temporary keystores, databases and replay state; no real credentials or private keys are committed. Suites cover canonicalization and malformed envelopes (`test_envelope.py`), hybrid encryption and AAD tampering (`test_hybrid.py`), Ed25519 signing (`test_signing.py`), keystore encryption and passphrase failure (`test_keystore.py`), fingerprints and TOFU (`test_fingerprints.py`, `test_tofu.py`), replay/ordering and persistence (`test_replay.py`), CLI behavior (`test_cli.py`, `test_send_cli.py`, `test_fingerprint_cli.py`), client/API integration (`test_client.py`, `test_sending.py`, `test_inbox.py`, `test_inbox_e2e.py`, `test_session.py`, `test_counters.py`, `test_key_exchange.py`, `test_auth_cli.py`), server auth/keys/relay/database (`tests/server/`), and the attack runner (`test_attack_script.py`).

Test collection on the reviewed branch snapshots gave the following totals. They are *not* additive, because the branches shared inherited tests and were created from different points in the history:

| Snapshot / branch | Scope | Tests collected | CI `lint-and-test` |
|---|---|---|---|
| `develop` before final integration | Merged baseline (PR #62); 224 tests passed on the report branch snapshot | 224 | Successful on merged PR #62 |
| PR #68 `m2/a1-login-lockout` | `develop` plus configurable login lockout and 9 tests | 233 | Successful |
| PR #66 `m4/a1-attack-evidence` | Client integration from PR #64 plus attack runner/evidence and tests | 362 | Successful |
| PR #63 `m3/a2-fingerprint-cli` | Fingerprint/TOFU CLI on an older base | 192 | Successful |
| PR #65 / PR #67 | Protocol specification and AI-usage declaration (PR #65); refined threat model (PR #67) | Documentation changes | Successful on each PR |

### 6.3 CI and repository workflow

`.github/workflows/ci.yml` runs on pushes to `main` and `develop` and on every pull request. On `ubuntu-latest` with Python 3.11 it installs the project with development dependencies (`pip install -e ".[dev]"`), runs `ruff check .`, `ruff format --check .` and `pytest`; the pytest wrapper exits successfully on exit code 5 only to tolerate the initial no-tests stage of the project. The repository also includes `.pre-commit-config.yaml` with whitespace/EOF/YAML/large-file checks, Ruff hooks and a `gitleaks` hook for local secret scanning; the GitHub Actions workflow itself runs linting, formatting and tests rather than invoking pre-commit.

The team workflow in `CONTRIBUTING.md` uses one issue per branch, branch names of the form `m<phase>/<owner><issue>-<slug>`, Conventional Commit messages, explicit file staging, no committed secrets or private keys, review by the other member, required green CI and approval before merge, merge commits only (no squash), branch deletion after merge, and a `develop` to `main` merge at milestone boundaries. The repository provides `.env.example` for configuration without secrets. All feature PRs #63–#68 had successful `lint-and-test` checks before integration; PRs #63–#69 are merged into `develop` for tag `v1.0`.

---

## 7. Experimental Results

### 7.1 Experimental setup and evidence package

The evidence package in `results/` was produced with synthetic accounts (`alice` and `bob`), temporary keystores, a temporary SQLite database and a real FastAPI relay server started in-process on `127.0.0.1`. The runner uses synthetic passwords, passphrases, keys, messages and canary values only; no real accounts, credentials, private keys or plaintext are committed. `results/README.md` documents the scope, expected outcomes, reproduction commands and limits of the evidence. It is reproduced from the repository root with:

```bash
source .venv/Scripts/activate && python scripts/run_attacks.py --output-dir results/attacks
source .venv/Scripts/activate && python scripts/verify_manifest.py
```

The manifest `results/manifest.sha256` lists the four attack logs with their SHA-256 digests; the verifier confirms that all four files match (`OK: 4 files match results/manifest.sha256`):

| Evidence file | Scenario | SHA-256 digest in manifest |
|---|---|---|
| `results/attacks/a-tampering.log` | Message tampering | `83e636efa1f97b56ecb82f9198428f8e1a429cbcf3e41f6ce7c2b8b268337095` |
| `results/attacks/b-key-substitution.log` | Server public-key substitution | `b3559a769e04d179606cc06117c2077518990ce47089ea9f0c75661556065e30` |
| `results/attacks/c-replay.log` | Replay and ordering | `32fd23e827fe62ae8702c49cd22666033ec25f7fe698239522d5ddb2a8061ce3` |
| `results/attacks/d-server-visibility.log` | Server visibility | `8a6005ba0af6365836764faf21afd87628c06477c724e0ff1759ebc6e762454c` |

### 7.2 Scenario results

| Scenario | Result | Key observations recorded in the log |
|---|---|---|
| a. Message tampering | PASS | Tampering with ciphertext, recipient header, counter header or signature produced `bad-signature` in all four cases; `state_unchanged=yes` and `plaintext_leaked=no` for every rejected variant; baseline delivery was accepted; the legitimate follow-up was accepted with `last_counter=1`. |
| b. Server key substitution | PASS | Replacing Bob's published RSA key or Ed25519 key with the attacker's key produced `exit_code=1` and `tofu-mismatch` before encryption; `before_encrypting=yes`, `passphrase_prompts=0`, `encrypt_calls=0`, `server_frames=0`, `counter_changed=no`; Bob's original published keys were restored after the test. |
| c. Replay and ordering | PASS | Exact replay: `replay` with `duplicate_message_id`; lower counter: `replay` with `counter_not_increasing`; stale timestamp: `stale` with `timestamp_too_old`; post-restart redelivery: `replay` with `duplicate_message_id`. Rejected cases left state unchanged and plaintext absent. A counter gap was accepted with `last_counter=2`. |
| d. Server visibility | PASS | Bob decrypted the canary message (`recipient-decrypted-message: yes`) while server activity was observed (`server-activity-observed: yes`). Scanning 3 database files, 10 server logs and 3 raw frames found no canary or plaintext (`no-leak`). |

The attack script shows that modified ciphertext, header or signature are rejected with `bad-signature` because the Ed25519 signature is verified before decryption; the GCM tag and AAD binding are covered separately by `tests/test_hybrid.py`. Its follow-up delivery is important because it shows that rejected messages did not advance the recipient's replay state. The key-substitution test confirms the fail-closed ordering: TOFU verification aborts the send before the keystore is unlocked, a counter is allocated, ciphertext is produced or any server frame is sent. The replay test shows that duplicate identifiers, non-increasing counters and stale timestamps are rejected before state mutation, that a lost message gap remains usable, and that persistence survives an inbox restart. The visibility test supports the relay's opacity claim for the scanned artifacts, while simultaneously confirming that the server observes delivery activity and metadata.

### 7.3 Interpretation and limits of the experiments

All four scenarios satisfy their expected outcomes (4/4 PASS), and the manifest verifies consistency with the packaged `manifest.sha256`; there is no external signature or timestamp, so it is an integrity check for reproducibility, not tamper-proofing. These results demonstrate that the tested rejection paths work as specified in the synthetic harness; they are not a proof of security. The harness runs client and server in one process on loopback, with no TLS, no Docker network namespace and no Wireshark capture, so it cannot establish behavior under a real network attacker, packet loss, host compromise or multi-node deployment. No latency, throughput or resource-consumption measurements were collected. The visibility scan checks the specified database files, logs and captured frames; it does not inspect process memory or the client's decrypted state, where plaintext must exist. Finally, account lockout is evaluated through unit tests and CI on PR #68 rather than through an attack log, and fingerprint CLI behavior is covered by tests on PR #63 rather than through an attack log.

---

## 8. Discussion and Limitations

### 8.1 What the results establish

Within its declared scope, the prototype implements a coherent end-to-end protection pipeline using standard primitives. The relay can deliver envelopes without receiving private keys or plaintext; recipients verify identity, signature, AEAD authentication, replay freshness and ordering before displaying a message; rejected tampered or substituted-key messages leave replay state untouched; and private keys are encrypted at rest. The attack evidence, test suite and CI results provide reproducibility and partial validation of these properties. The results also show the boundaries of the claim: the system protects message contents and integrity in the modeled flows, but not availability, metadata, forward secrecy or endpoints at runtime.

### 8.2 Limitations and residual risks

1. **No TLS.** Both the server and the client use plain HTTP/WS (default URL `http://127.0.0.1:8443`); TLS is not implemented and is listed as a limitation. On an untrusted network, passwords, session tokens, public keys, envelope headers and metadata are exposed, and an active attacker could intercept or tamper with traffic. E2EE still protects message contents from the relay, but TLS must be added before non-loopback deployment; local use is restricted to loopback or a trusted network.

2. **No offline message queue.** A recipient must have an open WebSocket connection. Otherwise the relay returns `recipient_offline`; the `message_queue` table exists only as schema and no store-and-forward or retry delivery is implemented.

3. **No session revocation endpoint.** There is no logout or token-revocation API. Sessions expire after the configured TTL (default 3600 seconds), and a `revoked_at` value is honoured if present in the database, but no endpoint sets it; a stolen token remains usable until expiry or manual database modification.

4. **Metadata remains visible to the server.** The relay sees usernames, who communicates with whom, timing, message frequency and approximate envelope size; `server-activity-observed: yes` in the visibility log confirms this. There is no padding, cover traffic, sealed sender or other metadata-hiding mechanism.

5. **No forward secrecy.** Every message uses a fresh AES-256-GCM key, but the key is wrapped with the recipient's long-term RSA-3072 public key. If that static private key is compromised later, previously recorded envelopes can be decrypted. There is no ephemeral X25519 exchange, ratchet or post-compromise security.

6. **Compromised endpoints are out of scope.** Malware, administrator access, a debugger or a compromised host can read plaintext, decrypted private keys, passphrases and session tokens from memory or the display. Python provides no secure memory wiping or remote attestation. In addition, the local `sessions.json` file is not encrypted by the keystore control, and a weak keystore passphrase remains offline-guessable.

7. **No Docker-isolated lab and no packet capture.** The attack evidence is generated by an in-process loopback runner with an ASGI/WebSocket capture wrapper, not a containerized `internal: true` network, separate hosts, traffic shaping or a Wireshark `.pcap`. Real-network attacker behavior, TLS-off traffic capture and network isolation are not tested.

8. **Ed25519 public-key/private-seed ambiguity.** Validation accepts any 32 raw bytes as an Ed25519 public key. A 32-byte private seed has the same length and would also be accepted by the server's parser, so the server cannot detect a client that mistakenly publishes its private seed; seed secrecy depends on correct client-side handling.

9. **Validation errors can reflect input.** FastAPI/Pydantic default HTTP 422 responses include the submitted `input`. Because the application does not override this handler in the documented code, a malformed registration payload or oversized login payload can echo the submitted password back in the response body. This requires an explicit exception handler or custom validation handling before deployment.

10. **No request-rate limiting, and lockout is not merged.** Argon2id hashing and dummy verification are implemented on `develop`, but there is no general rate limiter. Login lockout after repeated failures is implemented and tested on PR #68 (defaults: 5 failures and a 15-minute lock) but is not merged into `develop` at the documented snapshot; CI green on that branch does not make it part of the integrated baseline.

11. **TOFU first-contact gap and CLI integration gap.** TOFU detects a changed key only after a first pin; an attacker who controls the first contact can establish the pin unless the fingerprint is verified out of band. The fingerprint/TOFU API and tests are present, and fingerprint CLI support exists on PR #63, but on the PR #66 evidence branch the CLI `fingerprint` command is still a stub, so an ordinary CLI user cannot yet display, verify or reset a pin there without merging that work.

12. **Branch fragmentation.** Several important features live in open pull requests rather than on `develop`: client send/inbox integration and attack evidence (PR #66, built on PR #64), fingerprint CLI (PR #63), protocol and AI-usage documentation (PR #65), the refined threat model (PR #67), and login lockout (PR #68). CI passes individually on those PRs, but no single branch at this snapshot integrates all of them; an integration run and a consistent specification update are still needed.

13. **Other scope boundaries.** The protocol is two-party only; it has no group key management, multi-device synchronization or device linking. There is no formal verification, independent security audit or systematic side-channel analysis, and no performance benchmark against other messaging protocols. The evidence uses synthetic data and does not prove safety under all adversarial conditions.

---

## 9. Conclusion

The project designed and implemented a two-party end-to-end encrypted messaging prototype with an explicit threat model, a specified 13-field canonical envelope, hybrid AES-256-GCM/RSA-OAEP encryption, Ed25519 authentication, encrypted local key storage, SHA-256 fingerprinting with TOFU pinning, recipient-side replay protection and an opaque WebSocket relay. The repository documents the protocol and threat model, provides a pytest suite and reproducible attack scripts, and records sanitized evidence with a verified SHA-256 manifest. Within the synthetic in-process harness, all four attack scenarios produced their expected outcomes, and the tested rejection paths protected plaintext and replay state as designed.

The evaluation also makes the limits of the prototype clear. The system currently has no TLS, offline delivery, session-revocation endpoint, forward secrecy, metadata protection, rate limiting on the integrated baseline, Docker-isolated lab or packet capture, and several features remain on unmerged branches. In its present form it is an educational prototype and evidence-driven design study, not a production messaging system.

Future work should integrate the reviewed branches, add TLS and a revocation flow, implement an offline queue and ephemeral X25519/ratchet for forward secrecy, add rate limiting and synchronize the specifications, override validation error handling to prevent input reflection, and evaluate the system in a container-isolated multi-node lab with packet capture and performance measurements. A formal security review and external audit would be appropriate before claiming deployment readiness.

---

## 10. References

[1] Unger, N., Dechand, S., Bonneau, J., Fahl, S., Perl, H., Goldberg, I., & Smith, M. (2015). SoK: Secure Messaging. *2015 IEEE Symposium on Security and Privacy*, 232–249. https://doi.org/10.1109/SP.2015.22

[2] Cohn-Gordon, K., Cremers, C., Dowling, B., Garratt, L., & Stebila, D. (2017). A Formal Security Analysis of the Signal Messaging Protocol. *2017 IEEE European Symposium on Security and Privacy (EuroS&P)*, 451–466. https://doi.org/10.1109/EuroSP.2017.27

[3] Perrin, T., & Marlinspike, M. (2016). *The Double Ratchet Algorithm*. Signal Specification. https://signal.org/docs/specifications/doubleratchet/

[4] Rescorla, E. (2018). *The Transport Layer Security (TLS) Protocol Version 1.3*. RFC 8446. https://doi.org/10.17487/RFC8446

[5] Ylonen, T., & Lonvick, C. (2006). *The Secure Shell (SSH) Protocol Architecture*. RFC 4251. https://doi.org/10.17487/RFC4251

[6] Ylonen, T., & Lonvick, C. (2006). *The Secure Shell (SSH) Transport Layer Protocol*. RFC 4253. https://doi.org/10.17487/RFC4253

[7] Wendlandt, D., Andersen, D. G., & Perrig, A. (2008). Perspectives: Improving SSH-style Host Authentication with Multi-Path Probing. *Proceedings of the 2008 USENIX Annual Technical Conference (ATC)*.

[8] Dworkin, M. (2007). *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*. NIST Special Publication 800-38D. https://doi.org/10.6028/NIST.SP.800-38D

[9] Moriarty, K., Kaliski, B., Jonsson, J., & Rusch, A. (2016). *PKCS #1: RSA Cryptography Specifications Version 2.2*. RFC 8017. https://doi.org/10.17487/RFC8017

[10] Josefsson, S., & Liusvaara, I. (2017). *Edwards-Curve Digital Signature Algorithm (EdDSA)*. RFC 8032. https://doi.org/10.17487/RFC8032

[11] Biryukov, A., Dinu, D., Khovratovich, D., & Josefsson, S. (2021). *Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications*. RFC 9106. https://doi.org/10.17487/RFC9106

---

## 11. Declaration of AI Usage

AI assistants were used during planning, implementation, testing and documentation, as recorded in [`docs/ai-usage.md`](ai-usage.md). Claude was used for planning, issue breakdown, explanations of security and protocol concepts, and review suggestions. opencode with an AI model was used for code and documentation generation affecting client and server modules, tests, pull request descriptions and documentation. AI-generated output was used for the project plan and scaffolding, implementation, tests, pull request descriptions and documentation.

Every team member reviewed AI-assisted output before integration and can explain and defend the committed work. No AI-generated secrets, credentials, passwords or private keys were committed. Changes were checked with `pytest`, `ruff check .`, `ruff format --check .`, GitHub Actions CI, and review by the other team member.

## Team contributions

The team roles follow [`README.md`](../README.md): **Salwa Naciri — Cryptography & Client** was responsible for the threat model and cryptographic design decisions, the message envelope and canonicalization, the encrypted client keystore, hybrid encryption and Ed25519 signing, the client CLI/API flows, fingerprint and TOFU verification, client error handling, the tampering and key-substitution attack evidence and packaging, and the report and presentation. **Chaimaa Fadil — Server & Integration** was responsible for project and CI infrastructure, the protocol specification and sequence diagrams, the authentication server and session handling, recipient-side verification and replay protection, the WebSocket relay and data model, the attack runner and evidence infrastructure, the security analysis and reproducibility documentation, and delivery checks. Both members reviewed each other's pull requests, declared AI assistance in `docs/ai-usage.md`, and can explain the whole project; optional extensions such as X25519 forward secrecy, a Signal/Double Ratchet comparison and performance benchmarks were not implemented within the project period.

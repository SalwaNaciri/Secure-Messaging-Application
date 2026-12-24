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

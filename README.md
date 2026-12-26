# Secure Messaging Application

End-to-end encrypted chat application designed to stay confidential and tamper-proof even when the server and the network are untrusted.

> Academic project — **Cybersecurity course**, Master **Big Data & Cloud Computing**
> Project **P2: Secure Messaging Application** — Instructor: Meryem Janati Idrissi
> Team: **Salwa Naciri** · **Chaimaa Fadil**

---

## 1. Project overview

Messaging applications must protect what users say even if the server that relays their messages is curious or compromised, and even if an attacker controls the network. This project designs, implements and analyses a chat application built on **end-to-end encryption (E2EE)**: only the sender and the recipient can read a message. The server stores and relays ciphertext and the minimum metadata needed for delivery; it never sees plaintext or private keys.

The goal goes beyond "using encryption". We:

- define a **threat model** (who attacks, what they can do, what we protect);
- specify a **protocol** (message formats, sequence diagrams, error handling);
- implement it with **vetted cryptographic libraries only** — no home-made primitives;
- **attack our own system** in an isolated lab and keep evidence that each defense works;
- discuss **honestly what the design does not protect against**.

## 2. Security objectives

| Property | How it is achieved |
|---|---|
| Confidentiality | Hybrid encryption: a fresh AES-256-GCM key per message, wrapped for the recipient with RSA-3072 OAEP (SHA-256) |
| Integrity | AES-GCM authentication tag over the ciphertext and the bound header fields (AAD) |
| Authenticity | Ed25519 signature by the sender over the canonical message envelope |
| Replay / reordering protection | Per-sender counters, unique message IDs and a timestamp window, verified by the **recipient client** |
| Detection of key substitution | Fingerprints (SHA-256 over the RSA and Ed25519 public keys), trust-on-first-use pinning and out-of-band comparison |
| Account security | Argon2id password hashing, rate limiting / lockout, secure session tokens |
| Private key protection | Keys generated on the user's device and stored encrypted (Argon2id-derived key + AES-GCM); they never leave the client |
| Transport security | TLS between client and server, in addition to E2EE |

Sender ID, recipient ID, counter, timestamp and message ID are bound into both the AES-GCM AAD and the signature, so a valid message cannot be redirected to another user or replayed in another context.

## 3. Threat model (summary)

**Assets:** message contents, users' private keys, passwords, the binding between a user and their public keys.

**Adversaries considered:**
- passive network eavesdropper;
- active man-in-the-middle;
- curious or compromised server (can read its database, replay, drop or reorder messages, substitute public keys);
- thief of a user's device (encrypted keystore on disk).

**Out of scope / known limitations:** metadata (who talks to whom, when, message sizes), fully compromised endpoints (malware on the user's machine), denial of service, and forward secrecy (unless the optional X25519 extension is implemented).

The full analysis is in [`docs/threat-model.md`](docs/threat-model.md) and the protocol in [`docs/protocol-spec.md`](docs/protocol-spec.md).

## 4. Architecture

```
  Client (Alice)                     Relay server                      Client (Bob)
 ┌────────────────┐    TLS     ┌──────────────────────┐    TLS     ┌────────────────┐
 │ CLI            │◄─────────► │ Auth (Argon2id)      │ ◄────────► │ CLI            │
 │ Encrypted      │            │ Public key directory │            │ Encrypted      │
 │ keystore       │            │ WebSocket relay      │            │ keystore       │
 │ Encrypt + sign │            │ Ciphertext store     │            │ Verify + decrypt│
 │ Trust store    │            │ (no plaintext,       │            │ Replay checks  │
 └────────────────┘            │  no private keys)    │            └────────────────┘
                               └──────────────────────┘
```

**Stack:** Python 3.11 · `cryptography` · `argon2-cffi` · FastAPI + WebSockets · SQLite · pytest · Docker (isolated lab network).

## 5. Team and responsibilities

Both members review each other's work and must be able to explain the whole project during the oral defense.

### Salwa Naciri — Cryptography & Client

- **Threat model and design decisions:** assets, adversaries, trust boundaries, assumptions, out-of-scope threats and the threat-to-control mapping; cryptographic parameter choices recorded in an architecture decision record (ADR).
- **Message envelope:** field definitions and canonical serialization, so that encryption and signatures cover exactly the same bytes on every machine.
- **Client keystore:** generation of the RSA-3072 encryption key pair and the Ed25519 signing key pair on the user's device; private keys encrypted at rest with an Argon2id-derived key and AES-GCM; rejection of wrong passphrases and tampered keystores.
- **Hybrid encryption:** fresh random AES-256-GCM key and nonce per message, key wrapped with RSA-OAEP for the recipient, header fields bound as AAD.
- **Signing:** Ed25519 signature of the canonical envelope by the sender.
- **Client application:** command-line interface (register, login, send, inbox), API client and TLS configuration on the client side.
- **Public key verification:** fingerprint display, trust-on-first-use store, hard failure when a contact's key changes.
- **Client error handling:** clear, safe behaviour for tampered, replayed and unknown-key messages.
- **Attack tests:** message tampering and server key substitution (of either key), with collected evidence; packaging and sanitization of all evidence with a SHA-256 manifest.
- **Report and presentation:** abstract, introduction, threat model and design sections; final README, slides and demo script.

### Chaimaa Fadil — Server & Integration

- **Project infrastructure:** continuous integration (linting, tests, secret scanning), pre-commit hooks, issue and pull-request templates, milestones and labels.
- **Protocol specification:** protocol overview and sequence diagrams for registration, login, key publication and lookup, fingerprint verification, sending, receiving, offline delivery and errors.
- **Authentication server:** SQLite database schema, registration and login with salted Argon2id password hashes, secure session tokens with expiry and revocation, rate limiting and account lockout against brute force.
- **Verification on reception:** Ed25519 signature verification and AAD binding checks; recipient-side replay and ordering protection (counters, seen message IDs, timestamp window).
- **Relay server:** WebSocket message relay, ciphertext-only persistence, offline message queue and delivery, TLS configuration on the server side.
- **Isolated lab:** Docker Compose environment on an internal network without Internet access, including a TLS-off profile used only for traffic-capture evidence.
- **Attack tests:** traffic capture showing only ciphertext (plus a canary check on the server database and logs) and replay / out-of-order attacks, with collected evidence.
- **Security analysis:** limitations, results tables and reproduction commands.
- **Report and delivery:** implementation, results and related-work sections; full lab dry-run, final secret audit and `v1.0` release.

### Shared

- Reviewing each other's pull requests.
- Declaring AI assistance in [`docs/ai-usage.md`](docs/ai-usage.md).
- Optional extensions if time allows: forward secrecy with ephemeral X25519 keys, comparison with the Signal protocol / Double Ratchet, performance benchmarks.

## 6. Attack tests

All attacks run **only** inside the isolated Docker lab.

| Attack | Expected result |
|---|---|
| Traffic capture | Only ciphertext visible; a canary plaintext never appears on the wire, in the server database or in logs |
| Message tampering | Modified ciphertext, header or signature is detected and rejected |
| Replay / reordering | Duplicate, stale or out-of-order messages are rejected by the recipient |
| Server key substitution | Swapping a user's RSA or Ed25519 public key is detected through fingerprint mismatch |

Evidence (sanitized captures, logs, screenshots) is stored in [`results/`](results/).

## 7. Repository structure

```
Secure-Messaging-Application/
├── README.md          project overview (this file)
├── CONTRIBUTING.md    team workflow, commit and review rules
├── docs/              threat model, protocol spec, ADRs, report, figures, slides
├── src/               source code (client, server, shared crypto and protocol)
├── tests/             unit, integration and attack tests
├── results/           evidence, tables, plots, logs
├── data/              instructions only — no real or sensitive data
└── notebooks/         experiments and benchmarks
```

## 8. Getting started

Requirements: Python 3.11+. The server is for local use only (plain HTTP on 127.0.0.1:8443; TLS is a documented limitation).

Install: git clone https://github.com/SalwaNaciri/Secure-Messaging-Application.git; cd Secure-Messaging-Application; python -m venv .venv; activate it (.venv\Scripts\activate on Windows, source .venv/bin/activate elsewhere); pip install -e ".[dev]" (if the extra is missing: pip install -e . pytest ruff httpx).

Tests: python -m pytest -q ; python -m ruff check . ; python -m ruff format --check .

Demo (three terminals, default server URL `http://127.0.0.1:8443`):

1. Terminal 1 — server: `python -m securechat.server`.
2. Terminal 2 — Bob: `python -m securechat init --keystore bob.json --username bob` ; `python -m securechat register --keystore bob.json --username bob`.
3. Terminal 3 — Alice: `python -m securechat init --keystore alice.json --username alice` ; `python -m securechat register --keystore alice.json --username alice`.
4. Verify keys out-of-band before inbox and send. Both users must pin the other's fingerprint first (compare the code by phone and type `yes`):
   - Bob: `python -m securechat fingerprint alice --keystore bob.json`
   - Alice: `python -m securechat fingerprint bob --keystore alice.json`
5. Terminal 2 — Bob: start `python -m securechat inbox --keystore bob.json` (use `--once` for one message).
6. Terminal 3 — Alice: `python -m securechat send --keystore alice.json bob "hello bob"`.

For a non-default server, add `--server URL` to `register`, `fingerprint`, `inbox`, and `send`. If a contact's key changes, the client refuses to continue until the new fingerprint is verified (`python -m securechat fingerprint <user> --reset`).

Reproduce the attack evidence: python scripts/run_attacks.py ; python scripts/verify_manifest.py (logs in results/attacks/, details in results/README.md).

More documentation: docs/report.md, docs/threat-model.md, docs/protocol-spec.md, docs/adr/0001-crypto-parameters.md, docs/ai-usage.md.

## 9. Ethics, safety and academic integrity

- Attacks are performed only against our own system, inside an isolated lab with no Internet access.
- No secrets, private keys or real personal data are committed; test users and data are synthetic.
- Only vetted cryptographic libraries are used; no custom cryptographic primitives.
- Reused code, libraries and references are cited; AI assistance is declared in `docs/ai-usage.md`.
- This repository is private and shared only with the course instructor.

# Threat Model

This document defines what the secure messaging application protects, who may
attack it, where the trust boundaries are, and which control addresses each
threat. It is the reference for the protocol and the cryptographic design.

> Status: skeleton for Milestone 0. Sections 5–7 are still TODOs filled by the
> following threat-model issues; this file will be refined as the protocol
> specification and the implementation progress.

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

TODO: list metadata protection, denial of service, runtime endpoint compromise,
forward secrecy, side channels, key revocation and group/multi-device messaging.

## 7. Threat to control mapping

TODO: add a threat-to-control table mapping each threat (eavesdropping,
tampering, replay/reordering, key substitution, device theft, brute force,
transport interception) to its control.

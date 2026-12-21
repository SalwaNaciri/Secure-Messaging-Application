# Threat Model

This document defines what the secure messaging application protects, who may
attack it, where the trust boundaries are, and which control addresses each
threat. It is the reference for the protocol and the cryptographic design.

> Status: skeleton for Milestone 0. Sections 2–7 are TODOs filled by the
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
  out-of-band on first use (trust-on-first-use) and are alerted on change.

## 5. Assumptions

TODO: state assumptions on vetted libraries, CSPRNG, uncompromised endpoints,
out-of-band fingerprint verification and TLS.

## 6. Out-of-scope threats and limitations

TODO: list metadata protection, denial of service, runtime endpoint compromise,
forward secrecy, side channels, key revocation and group/multi-device messaging.

## 7. Threat to control mapping

TODO: add a threat-to-control table mapping each threat (eavesdropping,
tampering, replay/reordering, key substitution, device theft, brute force,
transport interception) to its control.

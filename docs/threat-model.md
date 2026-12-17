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

TODO: list assets (message contents, private keys, passwords, user-to-key
binding, sessions, metadata) and why each matters.

## 3. Adversaries

TODO: describe the passive eavesdropper, active MITM, curious or compromised
server, device thief and malicious authenticated user, with their capabilities.

## 4. Trust boundaries

TODO: describe the client device, server, network and public key directory
boundaries and what is trusted where.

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

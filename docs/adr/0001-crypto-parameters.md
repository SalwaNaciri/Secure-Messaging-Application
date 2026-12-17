# ADR 0001: Cryptographic Parameters

- **Status:** Proposed
- **Date:** 2026-12-06
- **Deciders:** Salwa Naciri, Chaimaa Fadil
- **Related:** #2, `docs/threat-model.md`

## Context

The application must provide confidentiality, integrity, authenticity, replay
protection and detection of public-key substitution, while never letting the
server see plaintext or private keys. We must use vetted cryptographic libraries
only and define no custom primitives. This ADR records the parameter choices
that the protocol, client and server rely on.

## Decision

- **Key wrapping (asymmetric encryption):** RSA-3072 with OAEP and SHA-256. A
  fresh AES-256-GCM key is generated per message and wrapped for the recipient
  with the recipient's RSA public key.
- **Message encryption (symmetric):** AES-256-GCM with a fresh random 256-bit
  key per message and a 96-bit nonce generated from `os.urandom` / `secrets`.
  A nonce is never reused with the same key.
- **Signatures:** Ed25519 over the canonical message envelope.
- **Password hashing and keystore KDF:** Argon2id, used both for server-side
  password hashing and for deriving the key that encrypts private keys at rest
  in the client keystore.
- **Fingerprints:** SHA-256 over **both** public keys (RSA encryption key and
  Ed25519 signing key), displayed for out-of-band verification and
  trust-on-first-use pinning.
- **Bound fields:** the AES-GCM AAD and the Ed25519 signature bind the sender
  ID, recipient ID, counter, timestamp and message ID.
- **Libraries:** `cryptography` and `argon2-cffi` only; randomness comes from
  `os.urandom` / `secrets`. No custom cryptographic primitives.

## Consequences

- Strong confidentiality, integrity and authenticity using standard, vetted
  primitives, with no home-made cryptography.
- Binding the header fields into AAD and the signature prevents redirecting a
  valid message to another user or replaying it in another context.
- No forward secrecy by default: a leaked long-term private key exposes past
  messages unless the optional X25519 extension is implemented.
- RSA-3072 is used only for key wrapping, not for signing (Ed25519 handles
  signatures) or bulk encryption (AES-256-GCM does); its larger keys add some
  size and CPU overhead compared with elliptic-curve key exchange.
- Argon2id parameters must be tuned for the deployment hardware.
- Metadata protection, key revocation and multi-device support remain out of
  scope (see the threat model).

## References

- `README.md` — security objectives
- `docs/threat-model.md` — assets, adversaries and threat-to-control mapping

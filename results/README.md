# Attack evidence (synthetic)

Sanitized logs from four synthetic attacks against the relay server and clients, plus the TLS-off lab traffic-capture evidence. All values are synthetic: no real accounts, passwords, passphrases, API keys, session tokens, private keys, plaintext messages, or canary values are written to these artifacts. The TLS-off lab pcap and analyzer report intentionally contain synthetic lab passwords and session tokens in clear because TLS is off; this is documented in `docs/lab.md` and is why TLS is required (issues #36, #12, #72).

Run from the repository root. The runner starts the real FastAPI relay server in-process on loopback with a temporary SQLite database, two synthetic users (`alice`, `bob`), temporary keystores, and one log per scenario.

```bash
source .venv/Scripts/activate && python scripts/run_attacks.py --output-dir results/attacks
```

The runner prints one `PASS`/`FAIL` line per scenario with the observed codes and exits non-zero if any scenario fails.

## a. Message tampering

Log: [`attacks/a-tampering.log`](attacks/a-tampering.log)

Reproduce:

```bash
source .venv/Scripts/activate && python scripts/run_attacks.py --output-dir results/attacks
```

- **Expected:** tampering with the ciphertext, recipient header, counter header, or signature is rejected by Bob's inbox with `bad-signature`; the replay state stays unchanged for every rejected message; a legitimate follow-up message is accepted.
- **Observed:** four tampered deliveries rejected with `bad-signature`; replay state unchanged (`state_unchanged=yes`) for all four; no plaintext leak; legitimate follow-up accepted with `last_counter=1`.

## b. Server key substitution

Log: [`attacks/b-key-substitution.log`](attacks/b-key-substitution.log)

Reproduce:

```bash
source .venv/Scripts/activate && python scripts/run_attacks.py --output-dir results/attacks
```

- **Expected:** when the compromised server replaces Bob's published RSA key, then his published Ed25519 key, with the attacker's key, Alice's send refuses with a non-zero exit and a TOFU mismatch before any passphrase prompt, key unlocking, counter allocation, encryption, or server frame. The original Bob keys are restored afterwards.
- **Observed:** both substitutions rejected with `exit_code=1` and `tofu-mismatch`; `passphrase_prompts=0`, `encrypt_calls=0`, `server_frames=0`, `counter_changed=no`; Bob's original published keys restored.

## c. Replay and ordering

Log: [`attacks/c-replay.log`](attacks/c-replay.log)

Reproduce:

```bash
source .venv/Scripts/activate && python scripts/run_attacks.py --output-dir results/attacks
```

- **Expected:** replaying the same envelope, lowering the counter, and sending a stale timestamp are each rejected with the exact reason code while leaving persisted replay state unchanged; a counter gap is accepted; redelivering an already accepted envelope after an inbox restart is rejected as a replay.
- **Observed:** `replay` (`replayed_message (duplicate_message_id)`), `replay` (`replayed_message (counter_not_increasing)`), and `stale` (`replayed_message (timestamp_too_old)`); replay state unchanged after every rejection; counter-gap message accepted with `last_counter=2`; post-restart redelivery rejected with `replay` (`replayed_message (duplicate_message_id)`) and state unchanged.

## d. Server visibility

Log: [`attacks/d-server-visibility.log`](attacks/d-server-visibility.log)

Reproduce:

```bash
source .venv/Scripts/activate && python scripts/run_attacks.py --output-dir results/attacks
```

- **Expected:** Bob decrypts a message containing a synthetic canary marker, while the server SQLite database files, captured server logs, and raw WebSocket frames received by the server contain neither the canary value nor the plaintext.
- **Observed:** `recipient-decrypted-message: yes`; `server-activity-observed: yes`; all canary/plaintext presence checks for database files, server logs, and raw frames report `no`; result `no-leak`.

## Limits of this evidence

- **In-process loopback:** the server and clients run in one process on `127.0.0.1`; separate hosts, process isolation, and real network conditions are not exercised.
- **No TLS:** the lab uses plain HTTP/WebSocket on loopback; TLS certificates, termination, and downgrade behavior are not tested.
- **No Docker lab:** there is no containerized multi-node deployment, network namespace isolation, or traffic shaping.
- **No Wireshark capture:** raw frames are observed through an in-process ASGI wrapper, not a packet capture; there is no `.pcap` or network-tap evidence.

## SHA-256 manifest

[`manifest.sha256`](manifest.sha256) lists every file in `results/attacks/` and `results/lab/` with its SHA-256 digest. Verify from the repository root:

```bash
source .venv/Scripts/activate && python scripts/verify_manifest.py
```

Equivalent standard command where `sha256sum` is available:

```bash
sha256sum -c results/manifest.sha256
```

After regenerating the logs or lab evidence, rebuild the manifest from the repository root:

```bash
sha256sum results/attacks/* results/lab/* > results/manifest.sha256
```

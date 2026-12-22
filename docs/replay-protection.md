# Replay and ordering protection (recipient side)

The relay server is untrusted: it can store, replay, drop or reorder
envelopes. The recipient client therefore decides on its own whether an
envelope is fresh, using `securechat.replay.ReplayGuard`.

## Rules

| Check | Rejection reason | Why |
|---|---|---|
| `message_id` already accepted | `duplicate_message_id` | exact replay |
| `counter` <= last accepted counter of the same `sender_id` | `counter_not_increasing` | stale or reordered message |
| `timestamp` older than `now - 300 000 ms` | `timestamp_too_old` | delayed replay |
| `timestamp` newer than `now + 300 000 ms` | `timestamp_in_future` | pre-dated message |

All rejections raise `ReplayError` with `code == "replayed_message"` (the
client-local code from `docs/API_CONTRACT.md`) and a `reason` from the table.

Counter **gaps are allowed** (e.g. 3 then 10): a lost message must not block a
conversation. Counters are tracked **per sender**.

## Where it sits in the receive pipeline

```
parse envelope -> verify Ed25519 signature -> unwrap key + AES-GCM decrypt
               -> guard.accept(envelope) -> display
```

`accept()` must run **after** signature verification and decryption succeed.
Otherwise a forged envelope with a huge counter could advance the state and
block real messages. `check()` is available to reject early without recording
anything. The checked fields are bound in the AAD and the signature, so the
server cannot change them without verification failing.

## Persistence

With `state_path=...`, the guard stores the last counter per sender and the
most recent message IDs (bounded, default 10 000) in a JSON file, written
atomically (temp file + rename). A replay is still rejected after a restart.
An evicted message ID stays protected by the counter, which only moves forward.

A corrupt or unknown-version state file raises `ReplayStateError` instead of
starting from empty state, because silently resetting would re-open replays.

## Tests

`tests/test_replay.py` covers duplicates, reordering, equal counters, gaps,
per-sender independence, the time window and its edges, no state change on
rejection, restart persistence, corrupt state, and ID eviction.

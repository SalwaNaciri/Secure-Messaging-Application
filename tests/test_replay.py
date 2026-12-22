import json
import uuid

import pytest

from securechat.replay import REPLAYED_MESSAGE, ReplayError, ReplayGuard, ReplayStateError

NOW = 1_765_929_600_000  # fixed clock, Unix milliseconds


def envelope(counter, *, sender="alice", message_id=None, timestamp=NOW):
    """Only the fields the replay guard reads (the rest is checked by crypto code)."""
    return {
        "sender_id": sender,
        "recipient_id": "bob",
        "message_id": message_id or str(uuid.uuid4()),
        "counter": counter,
        "timestamp": timestamp,
    }


@pytest.fixture
def guard():
    return ReplayGuard(clock=lambda: NOW)


def reason_of(guard, env):
    with pytest.raises(ReplayError) as rejected:
        guard.accept(env)
    assert rejected.value.code == REPLAYED_MESSAGE
    return rejected.value.reason


def test_in_order_messages_are_accepted(guard):
    for counter in range(5):
        guard.accept(envelope(counter))
    assert guard.last_counter("alice") == 4


def test_exact_replay_is_rejected(guard):
    first = envelope(0)
    guard.accept(first)
    assert reason_of(guard, dict(first)) == "duplicate_message_id"


def test_reused_message_id_with_new_counter_is_rejected(guard):
    first = envelope(0)
    guard.accept(first)
    assert reason_of(guard, envelope(1, message_id=first["message_id"])) == "duplicate_message_id"


def test_out_of_order_message_is_rejected(guard):
    guard.accept(envelope(0))
    guard.accept(envelope(5))
    assert reason_of(guard, envelope(3)) == "counter_not_increasing"


def test_same_counter_with_new_id_is_rejected(guard):
    guard.accept(envelope(7))
    assert reason_of(guard, envelope(7)) == "counter_not_increasing"


def test_gaps_are_allowed(guard):
    guard.accept(envelope(0))
    guard.accept(envelope(10))  # messages 1-9 lost: conversation continues
    assert guard.last_counter("alice") == 10


def test_counters_are_tracked_per_sender(guard):
    guard.accept(envelope(5, sender="alice"))
    guard.accept(envelope(0, sender="carol"))
    assert reason_of(guard, envelope(4, sender="alice")) == "counter_not_increasing"
    guard.accept(envelope(1, sender="carol"))


@pytest.mark.parametrize(
    ("offset", "reason"),
    [(-300_001, "timestamp_too_old"), (300_001, "timestamp_in_future")],
)
def test_timestamp_outside_window_is_rejected(guard, offset, reason):
    assert reason_of(guard, envelope(0, timestamp=NOW + offset)) == reason


@pytest.mark.parametrize("offset", [-300_000, 0, 300_000])
def test_timestamp_window_edges_are_accepted(guard, offset):
    guard.accept(envelope(0, timestamp=NOW + offset))


def test_custom_window():
    guard = ReplayGuard(window_ms=1_000, clock=lambda: NOW)
    assert reason_of(guard, envelope(0, timestamp=NOW - 1_001)) == "timestamp_too_old"
    with pytest.raises(ValueError):
        ReplayGuard(window_ms=0)


def test_rejected_message_does_not_change_state(guard):
    guard.accept(envelope(3))
    reason_of(guard, envelope(9, timestamp=NOW - 10**9))  # stale: rejected
    guard.accept(envelope(4))  # counter 9 was never recorded


def test_check_does_not_record(guard):
    env = envelope(0)
    guard.check(env)
    guard.check(env)
    guard.accept(env)


def test_accepts_objects_with_attributes(guard):
    class Envelope:
        sender_id, message_id, counter, timestamp = "alice", "m-1", 0, NOW

    guard.accept(Envelope())
    assert reason_of(guard, Envelope()) == "duplicate_message_id"


def test_state_survives_restart(tmp_path):
    path = tmp_path / "replay.json"
    first = envelope(0)
    ReplayGuard(clock=lambda: NOW, state_path=path).accept(first)

    restarted = ReplayGuard(clock=lambda: NOW, state_path=path)
    assert reason_of(restarted, first) == "duplicate_message_id"
    assert reason_of(restarted, envelope(0)) == "counter_not_increasing"
    restarted.accept(envelope(1))
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert saved["last_counter"] == {"alice": 1}
    assert len(saved["seen_message_ids"]) == 2


@pytest.mark.parametrize(
    "content", ["not json", "[]", '{"version": 99}', '{"version": 1, "last_counter": {}}']
)
def test_corrupt_state_fails_closed(tmp_path, content):
    path = tmp_path / "replay.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ReplayStateError):
        ReplayGuard(state_path=path)


def test_evicted_message_ids_are_still_protected_by_counter():
    guard = ReplayGuard(clock=lambda: NOW, max_seen_ids=2)
    old = envelope(0)
    guard.accept(old)
    guard.accept(envelope(1))
    guard.accept(envelope(2))  # "old" is evicted from the remembered IDs
    assert reason_of(guard, old) == "counter_not_increasing"

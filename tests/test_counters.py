"""Tests for persistent outbound message counters."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from securechat.counters import (
    COUNTER_SCHEMA_VERSION,
    CounterError,
    CounterStore,
    CounterValidationError,
)
from securechat.protocol.envelope import MAX_COUNTER

SERVER = "http://127.0.0.1:8443"


def test_missing_counter_store_starts_empty(tmp_path: Path) -> None:
    store = CounterStore.load(tmp_path / "missing.json")
    assert len(store) == 0
    assert store.get(SERVER, "alice", "bob") is None


def test_next_counter_increments_strictly_per_conversation() -> None:
    store = CounterStore()
    assert store.next(SERVER, "alice", "bob") == 0
    assert store.next(SERVER, "alice", "bob") == 1
    assert store.next(SERVER, "alice", "carol") == 0
    assert store.next(SERVER, "bob", "alice") == 0
    assert store.next("https://example.test", "alice", "bob") == 0
    assert store.get(SERVER, "alice", "bob") == 1
    assert len(store) == 4


def test_counter_store_normalizes_server_url() -> None:
    store = CounterStore()
    assert store.next(f"{SERVER}/", "alice", "bob") == 0
    assert store.get(SERVER, "alice", "bob") == 0
    payload = store.to_dict()
    assert payload["counters"] == [
        {"server": SERVER, "sender": "alice", "recipient": "bob", "counter": 0}
    ]


def test_counter_store_roundtrip(tmp_path: Path) -> None:
    store = CounterStore()
    store.next(SERVER, "alice", "bob")
    store.next(SERVER, "alice", "bob")
    store.next(SERVER, "alice", "carol")
    path = tmp_path / "nested" / "counters.json"
    store.save(path)
    loaded = CounterStore.load(path)
    assert loaded.get(SERVER, "alice", "bob") == 1
    assert loaded.get(SERVER, "alice", "carol") == 0
    assert next(iter(loaded.to_dict()["counters"])) == {
        "server": SERVER,
        "sender": "alice",
        "recipient": "bob",
        "counter": 1,
    }
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["schema_version"] == COUNTER_SCHEMA_VERSION


def test_counter_store_exhaustion() -> None:
    store = CounterStore({(SERVER, "alice", "bob"): MAX_COUNTER})
    with pytest.raises(CounterError):
        store.next(SERVER, "alice", "bob")


@pytest.mark.parametrize(
    "raw",
    [
        "{",
        '{"schema_version":1,"schema_version":1,"counters":[]}',
        '{"schema_version":2,"counters":[]}',
        '{"schema_version":true,"counters":[]}',
        '{"schema_version":1,"counters":{}}',
        '{"schema_version":1,"counters":[1]}',
        (
            '{"schema_version":1,"counters":['
            '{"server":"ftp://host","sender":"alice","recipient":"bob","counter":0}]}'
        ),
        (
            '{"schema_version":1,"counters":['
            '{"server":"http://host","sender":"bad user","recipient":"bob","counter":0}]}'
        ),
        (
            '{"schema_version":1,"counters":['
            '{"server":"http://host","sender":"alice","recipient":"bob","counter":-1}]}'
        ),
        (
            '{"schema_version":1,"counters":['
            '{"server":"http://host","sender":"alice","recipient":"bob","counter":true}]}'
        ),
        (
            '{"schema_version":1,"counters":['
            '{"server":"http://host","sender":"alice","recipient":"bob","counter":0,"x":1}]}'
        ),
        (
            '{"schema_version":1,"counters":['
            '{"server":"http://host","sender":"alice","recipient":"bob","counter":0},'
            '{"server":"http://host","sender":"alice","recipient":"bob","counter":1}]}'
        ),
    ],
)
def test_counter_store_rejects_malformed_data(raw: str) -> None:
    with pytest.raises(CounterValidationError):
        CounterStore.from_json(raw)


def test_counter_store_save_cleans_temp_file_on_replace_failure(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    def fail_replace(source: object, target: object) -> None:
        raise OSError("replace failed")

    monkeypatch.setattr("securechat.counters.os.replace", fail_replace)
    store = CounterStore()
    store.next(SERVER, "alice", "bob")
    target = tmp_path / "counters.json"
    with pytest.raises(OSError):
        store.save(target)
    assert not target.exists()
    assert list(tmp_path.iterdir()) == []

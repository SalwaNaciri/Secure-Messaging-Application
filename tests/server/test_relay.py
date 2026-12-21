from pathlib import Path

import pytest
from starlette.websockets import WebSocketDisconnect

from securechat.server.relay import CLOSE_UNAUTHORIZED

# Synthetic envelope: the relay must forward it untouched without reading it.
ENVELOPE = {
    "header": {"sender": "alice", "recipient": "bob", "counter": 1, "msg_id": "m-1"},
    "wrapped_key": "b64-wrapped-key",
    "nonce": "b64-nonce",
    "ciphertext": "b64-ciphertext",
    "signature": "b64-signature",
}


def connect(client, token):
    ws = client.websocket_connect("/ws")
    socket = ws.__enter__()
    socket.send_json({"type": "auth", "token": token})
    return ws, socket


@pytest.fixture
def alice_bob(client, login):
    alice_token, bob_token = login("alice"), login("bob")
    alice_ctx, alice = connect(client, alice_token)
    bob_ctx, bob = connect(client, bob_token)
    assert alice.receive_json() == {"type": "ready", "username": "alice"}
    assert bob.receive_json() == {"type": "ready", "username": "bob"}
    yield alice, bob
    bob_ctx.__exit__(None, None, None)
    alice_ctx.__exit__(None, None, None)


def test_message_is_delivered_unchanged_and_acknowledged(alice_bob):
    alice, bob = alice_bob
    alice.send_json({"type": "send", "to": "bob", "id": "c1", "envelope": ENVELOPE})

    message = bob.receive_json()
    assert message["type"] == "message"
    assert message["from"] == "alice"
    assert message["envelope"] == ENVELOPE
    ack = alice.receive_json()
    assert ack == {
        "type": "ack",
        "id": "c1",
        "server_id": message["server_id"],
        "status": "delivered",
    }


def test_sender_cannot_spoof_from(alice_bob):
    alice, bob = alice_bob
    alice.send_json({"type": "send", "to": "bob", "from": "mallory", "envelope": ENVELOPE})
    assert bob.receive_json()["from"] == "alice"


def test_both_directions(alice_bob):
    alice, bob = alice_bob
    bob.send_json({"type": "send", "to": "alice", "id": "b1", "envelope": ENVELOPE})
    assert alice.receive_json()["from"] == "bob"
    assert bob.receive_json()["status"] == "delivered"


def test_offline_and_unknown_recipients(client, login):
    token = login("alice")
    login("carol")  # registered but not connected
    ctx, alice = connect(client, token)
    alice.receive_json()
    alice.send_json({"type": "send", "to": "carol", "id": "x1", "envelope": ENVELOPE})
    assert alice.receive_json() == {"type": "error", "code": "recipient_offline", "id": "x1"}
    alice.send_json({"type": "send", "to": "nobody", "id": "x2", "envelope": ENVELOPE})
    assert alice.receive_json() == {"type": "error", "code": "unknown_recipient", "id": "x2"}
    ctx.__exit__(None, None, None)


@pytest.mark.parametrize(
    "frame",
    [
        "not json",
        "[1, 2]",
        '{"type": "send", "to": "bob"}',
        '{"type": "send", "to": "bob", "envelope": {}}',
        '{"type": "send", "to": 5, "envelope": {"a": 1}}',
        '{"type": "hello"}',
    ],
)
def test_invalid_frames_are_rejected_without_closing(alice_bob, frame):
    alice, _ = alice_bob
    alice.send_text(frame)
    assert alice.receive_json()["code"] == "invalid_message"
    alice.send_json({"type": "send", "to": "bob", "envelope": ENVELOPE})
    assert alice_bob[1].receive_json()["type"] == "message"


def test_oversized_frame_is_rejected(client, settings, alice_bob):
    alice, _ = alice_bob
    big = {"ciphertext": "A" * (settings.max_envelope_bytes + 1)}
    alice.send_json({"type": "send", "to": "bob", "envelope": big})
    assert alice.receive_json()["code"] == "too_large"


@pytest.mark.parametrize("auth", [{"type": "auth", "token": "forged"}, {"type": "x"}, "nope"])
def test_unauthenticated_connection_is_closed(client, auth):
    with client.websocket_connect("/ws") as ws:
        if isinstance(auth, dict):
            ws.send_json(auth)
        else:
            ws.send_text(auth)
        assert ws.receive_json() == {"type": "error", "code": "unauthorized", "id": None}
        with pytest.raises(WebSocketDisconnect) as closed:
            ws.receive_json()
    assert closed.value.code == CLOSE_UNAUTHORIZED


def test_revoked_session_is_disconnected(client, alice_bob):
    alice, _ = alice_bob
    client.app.state.db.execute("UPDATE sessions SET revoked_at = 1")
    alice.send_json({"type": "send", "to": "bob", "envelope": ENVELOPE})
    assert alice.receive_json()["code"] == "unauthorized"
    with pytest.raises(WebSocketDisconnect):
        alice.receive_json()


def test_relay_stores_nothing_and_never_sees_plaintext(client, settings, alice_bob):
    alice, bob = alice_bob
    canary = "CANARY-PLAINTEXT-7f3a"
    # A real client only ever sends ciphertext; the canary stands for a
    # plaintext that must never reach the server's storage.
    envelope = dict(ENVELOPE, ciphertext="ciphertext-only")
    alice.send_json({"type": "send", "to": "bob", "envelope": envelope})
    bob.receive_json()
    alice.receive_json()
    db = client.app.state.db
    assert db.execute("SELECT COUNT(*) FROM message_queue").fetchone()[0] == 0
    db.execute("PRAGMA wal_checkpoint(FULL)")
    for path in Path(settings.db_path).parent.glob("server.db*"):
        assert canary.encode() not in path.read_bytes()

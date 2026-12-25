"""WebSocket relay for end-to-end encrypted envelopes.

The relay never decrypts, inspects or logs envelopes: it routes the opaque
JSON object produced by the sender's client to the recipient.

Protocol on ``/ws`` (JSON text frames):

1. client → ``{"type": "auth", "token": "<session token>"}`` (first frame,
   within ``AUTH_TIMEOUT_SECONDS``). The token is sent in a frame rather than
   in the URL so it does not end up in access logs.
   server → ``{"type": "ready", "username": "alice"}``, or an ``unauthorized``
   error followed by close code 4401.
2. client → ``{"type": "send", "to": "bob", "id": "<client id>", "envelope": {...}}``
   - recipient online: bob receives ``{"type": "message", "server_id", "from",
     "received_at", "envelope"}`` and the sender gets ``{"type": "ack", "id",
     "server_id", "status": "delivered"}``;
   - otherwise the sender gets ``{"type": "error", "id", "code": ...}`` with
     ``recipient_offline`` (offline queue in #39), ``unknown_recipient``,
     ``invalid_message`` or ``too_large``.

``from`` is always the authenticated sender: a client cannot claim to be
someone else at the relay level. Recipients must still verify the Ed25519
signature, because the server itself is not trusted.
"""

import asyncio
import json
import uuid
from collections import defaultdict

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from securechat.server.auth import User, user_for_token

AUTH_TIMEOUT_SECONDS = 10
CLOSE_UNAUTHORIZED = 4401
MAX_CLIENT_ID_LENGTH = 64

router = APIRouter()


class ConnectionManager:
    """Open WebSocket connections per username (a user may have several)."""

    def __init__(self) -> None:
        self._connections: dict[str, set[WebSocket]] = defaultdict(set)

    def add(self, username: str, websocket: WebSocket) -> None:
        self._connections[username].add(websocket)

    def remove(self, username: str, websocket: WebSocket) -> None:
        sockets = self._connections.get(username)
        if sockets is not None:
            sockets.discard(websocket)
            if not sockets:
                del self._connections[username]

    def is_online(self, username: str) -> bool:
        return bool(self._connections.get(username))

    async def deliver(self, username: str, frame: dict) -> int:
        """Send a frame to every connection of a user; return how many received it."""
        delivered = 0
        for websocket in list(self._connections.get(username, ())):
            try:
                await websocket.send_json(frame)
                delivered += 1
            except (RuntimeError, WebSocketDisconnect):
                self.remove(username, websocket)
        return delivered


def _error(code: str, client_id: str | None = None) -> dict:
    return {"type": "error", "code": code, "id": client_id}


async def _authenticate(websocket: WebSocket) -> tuple[User, str] | None:
    try:
        raw = await asyncio.wait_for(websocket.receive_text(), AUTH_TIMEOUT_SECONDS)
        frame = json.loads(raw)
    except (TimeoutError, json.JSONDecodeError):
        frame = None
    token = frame.get("token") if isinstance(frame, dict) and frame.get("type") == "auth" else None
    user = user_for_token(
        websocket.app.state.db,
        token if isinstance(token, str) else None,
        now=int(websocket.app.state.settings.clock()),
    )
    return (user, token) if user else None


def _parse_send(raw: str) -> tuple[dict | None, str | None]:
    """Validate a ``send`` frame; return (frame, client id) or (None, client id)."""
    try:
        frame = json.loads(raw)
    except json.JSONDecodeError:
        return None, None
    if not isinstance(frame, dict):
        return None, None
    client_id = frame.get("id")
    if not isinstance(client_id, str) or len(client_id) > MAX_CLIENT_ID_LENGTH:
        client_id = None
    valid = (
        frame.get("type") == "send"
        and isinstance(frame.get("to"), str)
        and isinstance(frame.get("envelope"), dict)
        and frame["envelope"]
    )
    return (frame if valid else None), client_id


@router.websocket("/ws")
async def relay(websocket: WebSocket) -> None:
    await websocket.accept()
    try:
        authenticated = await _authenticate(websocket)
        if authenticated is None:
            await websocket.send_json(_error("unauthorized"))
            await websocket.close(code=CLOSE_UNAUTHORIZED)
            return
    except WebSocketDisconnect:
        return

    user, token = authenticated
    app = websocket.app
    manager: ConnectionManager = app.state.relay
    db = app.state.db
    max_bytes = app.state.settings.max_envelope_bytes

    manager.add(user.username, websocket)
    await websocket.send_json({"type": "ready", "username": user.username})
    try:
        while True:
            raw = await websocket.receive_text()
            # The session can expire or be revoked while the socket is open.
            server_now = int(app.state.settings.clock())
            if user_for_token(db, token, now=server_now) is None:
                await websocket.send_json(_error("unauthorized"))
                await websocket.close(code=CLOSE_UNAUTHORIZED)
                return
            if len(raw.encode("utf-8")) > max_bytes:
                await websocket.send_json(_error("too_large"))
                continue

            frame, client_id = _parse_send(raw)
            if frame is None:
                await websocket.send_json(_error("invalid_message", client_id))
                continue

            recipient = frame["to"]
            exists = db.execute("SELECT 1 FROM users WHERE username = ?", (recipient,)).fetchone()
            if exists is None:
                await websocket.send_json(_error("unknown_recipient", client_id))
                continue

            server_id = uuid.uuid4().hex
            delivered = await manager.deliver(
                recipient,
                {
                    "type": "message",
                    "server_id": server_id,
                    "from": user.username,
                    "received_at": server_now,
                    "envelope": frame["envelope"],
                },
            )
            if delivered:
                await websocket.send_json(
                    {"type": "ack", "id": client_id, "server_id": server_id, "status": "delivered"}
                )
            else:
                await websocket.send_json(_error("recipient_offline", client_id))
    except WebSocketDisconnect:
        pass
    finally:
        manager.remove(user.username, websocket)

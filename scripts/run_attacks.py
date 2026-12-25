"""Run the synthetic M4 attack scenarios against an in-process relay server."""

from __future__ import annotations

import argparse
import contextlib
import io
import logging
import socket
import sqlite3
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from unittest.mock import patch

import uvicorn
from websockets.sync.client import connect as ws_connect

from securechat.cli import main as cli_main
from securechat.client import (
    WS_TIMEOUT_SECONDS,
    ApiClient,
    _authenticate_ws,
    _receive_ws_frame,
    _send_ws_frame,
    _websocket_url,
)
from securechat.fingerprints import PeerPublicKeys
from securechat.key_exchange import server_key_payload
from securechat.keystore import (
    Keystore,
    UnlockedKeyMaterial,
    generate_keystore,
    save_keystore,
    unlock_keystore,
)
from securechat.protocol.envelope import MessageEnvelope, decode_b64url, encode_b64url
from securechat.replay import ReplayError, ReplayGuard
from securechat.sending import build_signed_envelope
from securechat.server.app import create_app
from securechat.server.config import Settings
from securechat.server.security import Argon2Params
from securechat.session import Session, SessionStore
from securechat.tofu import TofuStore

KEYSTORE_PASSPHRASE = "synthetic keystore passphrase"
SERVER_PASSWORD = "synthetic-server-password-123"
CANARY = "CANARY-9f3b"
VISIBILITY_PLAINTEXT = f"{CANARY} synthetic private payload 7d1e"
TAMPER_PLAINTEXT = "synthetic tampering target message"
REPLAY_BASELINE = "synthetic replay baseline"
REPLAY_GAP = "synthetic replay counter gap"
STALE_MESSAGE = "synthetic stale replay message"
KEY_SUBSTITUTION_MESSAGE = "synthetic key substitution message"
FAST_ARGON2 = Argon2Params(time_cost=1, memory_cost_kib=8, parallelism=1)
OUTPUT_NAMES = {
    "tampering": "a-tampering.log",
    "key-substitution": "b-key-substitution.log",
    "replay": "c-replay.log",
    "server-visibility": "d-server-visibility.log",
}


class _LogCapture(logging.Handler):
    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.messages: list[str] = []
        self.setFormatter(logging.Formatter("%(levelname)s %(name)s %(message)s"))

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(self.format(record))


class _FrameCapture:
    def __init__(self, app: Any) -> None:
        self._app = app
        self.frames: list[bytes] = []

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "websocket":
            await self._app(scope, receive, send)
            return

        async def capture_receive() -> dict[str, Any]:
            message = await receive()
            if message.get("type") == "websocket.receive":
                if message.get("text") is not None:
                    self.frames.append(str(message["text"]).encode("utf-8"))
                elif message.get("bytes") is not None:
                    self.frames.append(bytes(message["bytes"]))
            return message

        await self._app(scope, capture_receive, send)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_server(server: uvicorn.Server, server_url: str) -> None:
    from urllib.request import urlopen

    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if server.started:
            try:
                with urlopen(f"{server_url}/health", timeout=0.5) as response:
                    if response.status == 200:
                        return
            except OSError:
                pass
        time.sleep(0.02)
    raise AssertionError("in-process server did not start")


def _stop_server(server: uvicorn.Server, thread: threading.Thread) -> None:
    server.should_exit = True
    thread.join(timeout=10)
    if thread.is_alive():
        server.force_exit = True
        thread.join(timeout=5)


class RelayServer:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.settings = Settings(
            db_path=str(root / "server.db"),
            argon2=FAST_ARGON2,
        )
        self.url = ""
        self.app: Any = None
        self.capture: _FrameCapture | None = None
        self.logs = _LogCapture()
        self.loggers: list[logging.Logger] = []
        self._server: uvicorn.Server | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        port = _free_port()
        self.url = f"http://127.0.0.1:{port}"
        self.app = create_app(self.settings)
        self.capture = _FrameCapture(self.app)
        for name in ("", "uvicorn.error", "uvicorn.access"):
            logger = logging.getLogger(name)
            logger.addHandler(self.logs)
            self.loggers.append(logger)
        config = uvicorn.Config(
            self.capture,
            host="127.0.0.1",
            port=port,
            log_level="info",
            access_log=True,
            log_config=None,
        )
        self._server = uvicorn.Server(config)
        self._thread = threading.Thread(target=self._server.run, name="attack-relay", daemon=True)
        self._thread.start()
        _wait_for_server(self._server, self.url)

    def stop(self) -> None:
        if self._server is not None and self._thread is not None and self._thread.is_alive():
            _stop_server(self._server, self._thread)
        for logger in self.loggers:
            logger.removeHandler(self.logs)
        self.loggers.clear()


@dataclass
class UserState:
    username: str
    keystore: Keystore
    unlocked: UnlockedKeyMaterial
    session: Session
    keystore_path: Path
    session_path: Path
    tofu_path: Path
    counter_path: Path
    replay_path: Path


class AttackHarness:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.server = RelayServer(root)
        self.users: dict[str, UserState] = {}

    def __enter__(self) -> AttackHarness:
        self.root.mkdir(parents=True, exist_ok=True)
        self.server.start()
        client = ApiClient(self.server.url)
        for username, _peer in (("alice", "bob"), ("bob", "alice")):
            user_dir = self.root / username
            user_dir.mkdir()
            keystore = generate_keystore(
                username,
                KEYSTORE_PASSPHRASE,
                time_cost=1,
                memory_cost_kib=8192,
                parallelism=1,
                created_at=1,
            )
            unlocked = unlock_keystore(keystore, KEYSTORE_PASSPHRASE)
            keystore_path = user_dir / "keystore.json"
            save_keystore(keystore_path, keystore)
            session = _register_user(client, username, keystore)
            session_path = user_dir / "sessions.json"
            SessionStore([session]).save(session_path)
            tofu_path = user_dir / "tofu.json"
            self.users[username] = UserState(
                username=username,
                keystore=keystore,
                unlocked=unlocked,
                session=session,
                keystore_path=keystore_path,
                session_path=session_path,
                tofu_path=tofu_path,
                counter_path=user_dir / "counters.json",
                replay_path=user_dir / "replay.json",
            )
        for username, peer in (("alice", "bob"), ("bob", "alice")):
            tofu = TofuStore()
            tofu.repin(PeerPublicKeys.from_keystore(self.users[peer].keystore))
            tofu.save(self.users[username].tofu_path)
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.server.stop()


def _register_user(client: ApiClient, username: str, keystore: Keystore) -> Session:
    if client.register(username, SERVER_PASSWORD) != username:
        raise AssertionError("registration returned a different username")
    session = client.login(username, SERVER_PASSWORD)
    if client.me(session.token) != username:
        raise AssertionError("session confirmation returned a different username")
    if client.publish_keys(session.token, **server_key_payload(keystore)) != username:
        raise AssertionError("key publication returned a different username")
    return session


@contextlib.contextmanager
def _patched_cli_user(user: UserState) -> Iterator[list[str]]:
    prompts: list[str] = []

    def fake_getpass(prompt: str = "") -> str:
        prompts.append(prompt)
        return KEYSTORE_PASSPHRASE

    with ExitStack() as stack:
        stack.enter_context(patch("securechat.cli.default_session_path", lambda: user.session_path))
        stack.enter_context(patch("securechat.cli.default_tofu_path", lambda: user.tofu_path))
        stack.enter_context(patch("securechat.cli.default_counter_path", lambda: user.counter_path))
        stack.enter_context(patch("securechat.cli.default_replay_path", lambda: user.replay_path))
        stack.enter_context(patch("securechat.cli.getpass.getpass", fake_getpass))
        yield prompts


@dataclass
class InboxRun:
    exit_code: int
    stdout: str
    stderr: str
    server_id: str


def _send_envelope_dict(
    harness: AttackHarness,
    sender: UserState,
    recipient: str,
    envelope: dict[str, object],
) -> str:
    deadline = time.monotonic() + WS_TIMEOUT_SECONDS
    with ws_connect(
        _websocket_url(harness.server.url),
        open_timeout=WS_TIMEOUT_SECONDS,
        close_timeout=WS_TIMEOUT_SECONDS,
        max_size=1024 * 1024,
    ) as connection:
        _authenticate_ws(connection, sender.session.token, sender.username, deadline)
        _send_ws_frame(
            connection,
            {
                "type": "send",
                "to": recipient,
                "id": envelope["message_id"],
                "envelope": envelope,
            },
        )
        while True:
            frame = _receive_ws_frame(connection, deadline)
            kind = frame.get("type")
            if kind == "ack":
                return str(frame.get("server_id"))
            if kind == "error":
                raise RuntimeError(f"server rejected frame: {frame.get('code')}")
            raise RuntimeError("unexpected server frame")


def _deliver_and_run_inbox(
    harness: AttackHarness,
    envelope: dict[str, object],
    *,
    sender: UserState,
    recipient: UserState,
) -> InboxRun:
    out = io.StringIO()
    err = io.StringIO()
    result: dict[str, Any] = {}

    def run_inbox() -> None:
        try:
            with (
                contextlib.redirect_stdout(out),
                contextlib.redirect_stderr(err),
                _patched_cli_user(recipient),
            ):
                code = cli_main(
                    [
                        "inbox",
                        "--keystore",
                        str(recipient.keystore_path),
                        "--server",
                        harness.server.url,
                        "--once",
                    ]
                )
                result["exit_code"] = code
        except BaseException as exc:
            result["error"] = exc

    thread = threading.Thread(target=run_inbox, name="attack-inbox", daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    relay = harness.server.app.state.relay
    while not relay.is_online(recipient.username):
        if "error" in result:
            thread.join(timeout=5)
            raise result["error"]
        if not thread.is_alive():
            raise RuntimeError("inbox exited before connecting to relay")
        if time.monotonic() > deadline:
            raise TimeoutError("inbox did not connect to relay")
        time.sleep(0.02)
    try:
        server_id = _send_envelope_dict(
            harness,
            sender,
            recipient.username,
            envelope,
        )
    finally:
        thread.join(timeout=15)
    if thread.is_alive():
        raise TimeoutError("inbox did not exit after one message")
    if "error" in result:
        raise result["error"]
    return InboxRun(
        exit_code=int(result.get("exit_code", -1)),
        stdout=out.getvalue(),
        stderr=err.getvalue(),
        server_id=server_id,
    )


def _rejection_code(stderr: str) -> str | None:
    for line in stderr.splitlines():
        stripped = line.strip()
        if stripped.startswith("rejected message: "):
            return stripped.split(": ", 1)[1].strip()
    return None


def _peer_keys(harness: AttackHarness, username: str) -> PeerPublicKeys:
    return PeerPublicKeys.from_keystore(harness.users[username].keystore)


def _envelope(
    harness: AttackHarness,
    *,
    plaintext: str,
    counter: int,
    timestamp: int | None = None,
    message_id: str | None = None,
) -> MessageEnvelope:
    return build_signed_envelope(
        keystore=harness.users["alice"].keystore,
        unlocked=harness.users["alice"].unlocked,
        peer_keys=_peer_keys(harness, "bob"),
        plaintext=plaintext,
        counter=counter,
        timestamp=timestamp,
        message_id=message_id,
    )


def _state_bytes(path: Path) -> bytes | None:
    return path.read_bytes() if path.exists() else None


def _replay_detail(user: UserState, envelope: dict[str, object]) -> str:
    guard = ReplayGuard(state_path=user.replay_path)
    try:
        guard.check(MessageEnvelope.from_dict(envelope))
    except ReplayError as exc:
        return f"{exc.code} ({exc.reason})"
    return "accepted"


def _scenario_log(
    output_dir: Path,
    key: str,
    label: str,
    passed: bool,
    observed: list[str],
    details: list[str],
) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / OUTPUT_NAMES[key]
    observed_text = ", ".join(observed) if observed else "none"
    lines = [
        f"scenario: {label}",
        f"result: {'PASS' if passed else 'FAIL'}",
        f"observed_rejection_codes: {observed_text}",
        *details,
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"{'PASS' if passed else 'FAIL'} {label}: observed={observed_text}")
    return path


def run_tampering_attack(harness: AttackHarness, output_dir: Path) -> bool:
    details: list[str] = []
    observed: list[str] = []
    passed = True
    bob = harness.users["bob"]
    alice = harness.users["alice"]
    bob.replay_path.unlink(missing_ok=True)
    try:
        baseline = _envelope(harness, plaintext=REPLAY_BASELINE, counter=0)
        baseline_run = _deliver_and_run_inbox(
            harness,
            baseline.to_dict(),
            sender=alice,
            recipient=bob,
        )
        baseline_ok = (
            baseline_run.exit_code == 0
            and REPLAY_BASELINE in baseline_run.stdout
            and _rejection_code(baseline_run.stderr) is None
        )
        if not baseline_ok:
            passed = False
            details.append("baseline delivery: FAIL")
        else:
            details.append("baseline delivery: accepted")
        before_state = _state_bytes(bob.replay_path)
        target = _envelope(harness, plaintext=TAMPER_PLAINTEXT, counter=1)
        variants: list[tuple[str, dict[str, object], str]] = []

        cipher = bytearray(decode_b64url(str(target.to_dict()["ciphertext"])))
        cipher[0] ^= 0x01
        cipher_data = target.to_dict()
        cipher_data["ciphertext"] = encode_b64url(bytes(cipher))
        variants.append(("ciphertext", cipher_data, "bad-signature"))

        recipient_data = target.to_dict()
        recipient_data["recipient_id"] = "bob!"
        variants.append(("header-recipient", recipient_data, "bad-signature"))

        counter_data = target.to_dict()
        counter_data["counter"] = 2
        variants.append(("header-counter", counter_data, "bad-signature"))

        signature = bytearray(decode_b64url(str(target.to_dict()["signature"])))
        signature[0] ^= 0x01
        signature_data = target.to_dict()
        signature_data["signature"] = encode_b64url(bytes(signature))
        variants.append(("signature", signature_data, "bad-signature"))

        for name, data, expected in variants:
            run = _deliver_and_run_inbox(harness, data, sender=alice, recipient=bob)
            code = _rejection_code(run.stderr)
            observed.append(code or "accepted")
            state_unchanged = _state_bytes(bob.replay_path) == before_state
            leaked = TAMPER_PLAINTEXT in (run.stdout + run.stderr)
            ok = code == expected and state_unchanged and not leaked
            if not ok:
                passed = False
            details.append(
                f"{name}: observed={code or 'accepted'} expected={expected} "
                f"state_unchanged={'yes' if state_unchanged else 'no'} "
                f"plaintext_leaked={'yes' if leaked else 'no'}"
            )

        final_run = _deliver_and_run_inbox(
            harness,
            target.to_dict(),
            sender=alice,
            recipient=bob,
        )
        final_ok = (
            final_run.exit_code == 0
            and TAMPER_PLAINTEXT in final_run.stdout
            and _rejection_code(final_run.stderr) is None
        )
        if not final_ok:
            passed = False
        post_state = ReplayGuard(state_path=bob.replay_path)
        details.append(
            f"legitimate-follow-up: {'accepted' if final_ok else 'failed'} "
            f"last_counter={post_state.last_counter('alice')}"
        )
    except BaseException as exc:
        passed = False
        details.append(f"error: {type(exc).__name__}: {exc}")
    _scenario_log(output_dir, "tampering", "a. tampering", passed, observed, details)
    return passed


def _update_published_bob_keys(
    harness: AttackHarness,
    *,
    rsa_pem: str,
    ed25519_b64: str,
) -> None:
    db_path = Path(harness.server.settings.db_path)
    with sqlite3.connect(str(db_path)) as connection:
        connection.execute(
            "UPDATE public_keys SET rsa_public_pem = ?, ed25519_public_b64 = ?, "
            "updated_at = ? WHERE user_id = (SELECT id FROM users WHERE username = ?)",
            (rsa_pem, ed25519_b64, int(time.time()), "bob"),
        )
        connection.commit()


def run_key_substitution_attack(harness: AttackHarness, output_dir: Path) -> bool:
    details: list[str] = []
    observed: list[str] = []
    passed = True
    alice = harness.users["alice"]
    bob = harness.users["bob"]
    bob_original = server_key_payload(bob.keystore)
    attacker = generate_keystore(
        "mallory",
        KEYSTORE_PASSPHRASE,
        time_cost=1,
        memory_cost_kib=8192,
        parallelism=1,
        created_at=1,
    )
    attacker_payload = server_key_payload(attacker)
    try:
        cases = (
            (
                "rsa-key-substitution",
                attacker_payload["rsa_public_pem"],
                bob_original["ed25519_public_b64"],
            ),
            (
                "ed25519-key-substitution",
                bob_original["rsa_public_pem"],
                attacker_payload["ed25519_public_b64"],
            ),
        )
        for name, rsa_pem, ed_b64 in cases:
            _update_published_bob_keys(harness, rsa_pem=rsa_pem, ed25519_b64=ed_b64)
            alice.counter_path.unlink(missing_ok=True)
            before_frames = len(harness.server.capture.frames)
            encrypt_calls = 0
            out = io.StringIO()
            err = io.StringIO()
            import securechat.cli as cli_module

            original_build = cli_module.build_signed_envelope

            def tracked_build(
                *args: Any,
                _base: Any = original_build,
                **kwargs: Any,
            ) -> Any:
                nonlocal encrypt_calls
                encrypt_calls += 1
                return _base(*args, **kwargs)

            with (
                contextlib.redirect_stdout(out),
                contextlib.redirect_stderr(err),
                _patched_cli_user(alice) as prompts,
                patch("securechat.cli.build_signed_envelope", tracked_build),
            ):
                code = cli_main(
                    [
                        "send",
                        "bob",
                        KEY_SUBSTITUTION_MESSAGE,
                        "--keystore",
                        str(alice.keystore_path),
                        "--server",
                        harness.server.url,
                    ]
                )
            frames_added = len(harness.server.capture.frames) - before_frames
            counter_changed = alice.counter_path.exists()
            refused = (
                code != 0
                and "TOFU key change rejected for bob" in err.getvalue()
                and not prompts
                and encrypt_calls == 0
                and frames_added == 0
                and not counter_changed
                and KEY_SUBSTITUTION_MESSAGE not in (out.getvalue() + err.getvalue())
            )
            observed.append("tofu-mismatch" if refused else f"exit-code-{code}")
            if not refused:
                passed = False
            details.append(
                f"{name}: exit_code={code} "
                f"observed={'tofu-mismatch' if refused else 'not-refused'} "
                f"before_encrypting={'yes' if refused else 'no'} "
                f"passphrase_prompts={len(prompts)} encrypt_calls={encrypt_calls} "
                f"server_frames={frames_added} counter_changed={'yes' if counter_changed else 'no'}"
            )
        details.append("server for bob public keys restored after attack")
    except BaseException as exc:
        passed = False
        details.append(f"error: {type(exc).__name__}: {exc}")
    finally:
        _update_published_bob_keys(
            harness,
            rsa_pem=str(bob_original["rsa_public_pem"]),
            ed25519_b64=str(bob_original["ed25519_public_b64"]),
        )
    _scenario_log(
        output_dir,
        "key-substitution",
        "b. key substitution",
        passed,
        observed,
        details,
    )
    return passed


def run_replay_attack(harness: AttackHarness, output_dir: Path) -> bool:
    details: list[str] = []
    observed: list[str] = []
    passed = True
    alice = harness.users["alice"]
    bob = harness.users["bob"]
    bob.replay_path.unlink(missing_ok=True)
    try:
        baseline = _envelope(harness, plaintext=REPLAY_BASELINE, counter=0)
        run = _deliver_and_run_inbox(harness, baseline.to_dict(), sender=alice, recipient=bob)
        if not (
            run.exit_code == 0
            and REPLAY_BASELINE in run.stdout
            and _rejection_code(run.stderr) is None
        ):
            passed = False
            details.append("baseline: FAIL")
        else:
            details.append("baseline: accepted")

        cases: list[tuple[str, MessageEnvelope, str, str]] = []
        cases.append(("duplicate-envelope", baseline, "replay", "duplicate_message_id"))
        lower = _envelope(harness, plaintext="synthetic lower counter message", counter=0)
        cases.append(("lower-counter", lower, "replay", "counter_not_increasing"))
        stale_timestamp = time.time_ns() // 1_000_000 - 10_000_000
        stale = _envelope(
            harness,
            plaintext=STALE_MESSAGE,
            counter=1,
            timestamp=stale_timestamp,
        )
        cases.append(("stale-timestamp", stale, "stale", "timestamp_too_old"))

        for name, envelope, expected_code, detail in cases:
            before = _state_bytes(bob.replay_path)
            replay_detail = _replay_detail(bob, envelope.to_dict())
            run = _deliver_and_run_inbox(
                harness,
                envelope.to_dict(),
                sender=alice,
                recipient=bob,
            )
            code = _rejection_code(run.stderr)
            observed.append(code or "accepted")
            unchanged = _state_bytes(bob.replay_path) == before
            leaked = envelope_plaintext_absent(run.stdout + run.stderr, name)
            ok = code == expected_code and detail in replay_detail and unchanged and leaked
            if not ok:
                passed = False
            details.append(
                f"{name}: observed={code or 'accepted'} expected={expected_code} "
                f"reason={replay_detail} state_unchanged={'yes' if unchanged else 'no'} "
                f"plaintext_absent={'yes' if leaked else 'no'}"
            )

        gap = _envelope(harness, plaintext=REPLAY_GAP, counter=2)
        gap_run = _deliver_and_run_inbox(harness, gap.to_dict(), sender=alice, recipient=bob)
        gap_ok = (
            gap_run.exit_code == 0
            and REPLAY_GAP in gap_run.stdout
            and _rejection_code(gap_run.stderr) is None
        )
        gap_state = ReplayGuard(state_path=bob.replay_path)
        if not gap_ok or gap_state.last_counter("alice") != 2:
            passed = False
        details.append(
            f"counter-gap: {'accepted' if gap_ok else 'failed'} "
            f"last_counter={gap_state.last_counter('alice')}"
        )

        before_restart = _state_bytes(bob.replay_path)
        restart_detail = _replay_detail(bob, gap.to_dict())
        restart_run = _deliver_and_run_inbox(
            harness,
            gap.to_dict(),
            sender=alice,
            recipient=bob,
        )
        restart_code = _rejection_code(restart_run.stderr)
        observed.append(restart_code or "accepted")
        restart_ok = (
            restart_code == "replay"
            and "duplicate_message_id" in restart_detail
            and _state_bytes(bob.replay_path) == before_restart
            and REPLAY_GAP not in (restart_run.stdout + restart_run.stderr)
        )
        if not restart_ok:
            passed = False
        details.append(
            f"inbox-restart-redelivery: observed={restart_code or 'accepted'} "
            f"reason={restart_detail} state_unchanged="
            f"{'yes' if _state_bytes(bob.replay_path) == before_restart else 'no'}"
        )
    except BaseException as exc:
        passed = False
        details.append(f"error: {type(exc).__name__}: {exc}")
    _scenario_log(output_dir, "replay", "c. replay", passed, observed, details)
    return passed


def envelope_plaintext_absent(text: str, case_name: str) -> bool:
    plaintexts = {
        "duplicate-envelope": REPLAY_BASELINE,
        "lower-counter": "synthetic lower counter message",
        "stale-timestamp": STALE_MESSAGE,
    }
    return plaintexts.get(case_name, "") not in text


def run_server_visibility_attack(harness: AttackHarness, output_dir: Path) -> bool:
    details: list[str] = []
    observed: list[str] = []
    passed = True
    alice = harness.users["alice"]
    bob = harness.users["bob"]
    bob.replay_path.unlink(missing_ok=True)
    try:
        envelope = _envelope(harness, plaintext=VISIBILITY_PLAINTEXT, counter=0)
        before_logs = len(harness.server.logs.messages)
        before_frames = len(harness.server.capture.frames)
        run = _deliver_and_run_inbox(
            harness,
            envelope.to_dict(),
            sender=alice,
            recipient=bob,
        )
        received = (
            run.exit_code == 0
            and VISIBILITY_PLAINTEXT in run.stdout
            and _rejection_code(run.stderr) is None
        )
        if not received:
            passed = False
        details.append(f"recipient-decrypted-message: {'yes' if received else 'no'}")

        db_path = Path(harness.server.settings.db_path)
        db_files = sorted(db_path.parent.glob(f"{db_path.name}*"))
        db_bytes = b"".join(path.read_bytes() for path in db_files)
        log_bytes = "\n".join(harness.server.logs.messages[before_logs:]).encode("utf-8")
        frame_bytes = b"\n".join(harness.server.capture.frames[before_frames:])
        server_activity = len(harness.server.capture.frames) > before_frames
        needles = (CANARY.encode("utf-8"), VISIBILITY_PLAINTEXT.encode("utf-8"))
        db_leaks = [needle for needle in needles if needle in db_bytes]
        log_leaks = [needle for needle in needles if needle in log_bytes]
        frame_leaks = [needle for needle in needles if needle in frame_bytes]
        clean = received and server_activity and not db_leaks and not log_leaks and not frame_leaks
        if not clean:
            passed = False
        observed.append("no-leak" if clean else "leak-detected")
        details.extend(
            [
                f"server-activity-observed: {'yes' if server_activity else 'no'}",
                f"db-files-scanned: {len(db_files)}",
                "db-canary-present: " + ("yes" if needles[0] in db_bytes else "no"),
                "db-plaintext-present: " + ("yes" if needles[1] in db_bytes else "no"),
                "logs-scanned: " + str(len(harness.server.logs.messages) - before_logs),
                "logs-canary-present: " + ("yes" if needles[0] in log_bytes else "no"),
                "logs-plaintext-present: " + ("yes" if needles[1] in log_bytes else "no"),
                f"raw-frames-scanned: {len(harness.server.capture.frames) - before_frames}",
                "raw-frames-canary-present: " + ("yes" if needles[0] in frame_bytes else "no"),
                "raw-frames-plaintext-present: " + ("yes" if needles[1] in frame_bytes else "no"),
            ]
        )
    except BaseException as exc:
        passed = False
        details.append(f"error: {type(exc).__name__}: {exc}")
    _scenario_log(
        output_dir,
        "server-visibility",
        "d. server visibility",
        passed,
        observed,
        details,
    )
    return passed


def run_attack_suite(output_dir: Path | None = None) -> bool:
    destination = output_dir or (Path(__file__).resolve().parents[1] / "results" / "attacks")
    destination.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="securechat-attacks-") as temp_dir:
        harness_root = Path(temp_dir)
        with AttackHarness(harness_root) as harness:
            results = [
                run_tampering_attack(harness, destination),
                run_key_substitution_attack(harness, destination),
                run_replay_attack(harness, destination),
                run_server_visibility_attack(harness, destination),
            ]
    return all(results)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=None)
    args = parser.parse_args(argv)
    return 0 if run_attack_suite(args.output_dir) else 1


if __name__ == "__main__":
    sys.exit(main())

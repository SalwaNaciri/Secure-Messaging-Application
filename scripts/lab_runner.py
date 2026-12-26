"""Run the synthetic lab flow inside the isolated client container (issues #70/#71).

The runner checks that external TCP and DNS access are blocked, registers two
synthetic users, pins their fingerprints non-interactively, delivers one
canary message through the real CLI inbox, and writes safe JSON/text reports.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import socket
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Any
from unittest.mock import patch
from urllib.request import urlopen

import securechat.client as client_module
from securechat.cli import main as cli_main
from securechat.client import ApiClient, ApiError
from securechat.fingerprints import PeerPublicKeys
from securechat.keystore import generate_keystore, save_keystore, unlock_keystore
from securechat.sending import build_signed_envelope
from securechat.session import SessionStore
from securechat.tofu import TofuStore

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SERVER_URL = "http://server:8443"
DEFAULT_TIMEOUT_SECONDS = 15.0
CANARY = "CANARY-LAB-7c2e"
MESSAGE = f"{CANARY} synthetic lab message"
ISOLATION_TCP_HOST = "1.1.1.1"
ISOLATION_TCP_PORT = 443
ISOLATION_DNS_HOST = "example.com"
ISOLATION_DNS_PORT = 443
_ORIGINAL_WS_CONNECT = client_module.ws_connect


def _ws_connect_without_compression(*args: Any, **kwargs: Any) -> Any:
    # Keep WebSocket JSON visible in the lab capture so the ciphertext field
    # can be used as a positive control; TLS remains off in this lab.
    kwargs["compression"] = None
    return _ORIGINAL_WS_CONNECT(*args, **kwargs)


def _attack_helpers() -> ModuleType:
    scripts_dir = str(Path(__file__).resolve().parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import run_attacks

    return run_attacks


def _safe(text: str) -> str:
    return text.replace(MESSAGE, "[REDACTED]").replace(CANARY, "[REDACTED]")


def _check_tcp(host: str, port: int, timeout: float) -> dict[str, object]:
    target = f"{host}:{port}"
    try:
        connection = socket.create_connection((host, port), timeout=timeout)
    except OSError as exc:
        return {
            "name": f"tcp_{target}",
            "kind": "tcp",
            "target": target,
            "blocked": True,
            "detail": f"{type(exc).__name__}: {exc}",
        }
    connection.close()
    return {
        "name": f"tcp_{target}",
        "kind": "tcp",
        "target": target,
        "blocked": False,
        "detail": "connection succeeded",
    }


def _check_dns(host: str, port: int) -> dict[str, object]:
    target = f"{host}:{port}"
    try:
        addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        return {
            "name": f"dns_{target}",
            "kind": "dns",
            "target": target,
            "blocked": True,
            "detail": f"{type(exc).__name__}: {exc}",
        }
    return {
        "name": f"dns_{target}",
        "kind": "dns",
        "target": target,
        "blocked": False,
        "detail": f"resolution succeeded ({len(addresses)} addresses)",
    }


def check_isolation(timeout: float = DEFAULT_TIMEOUT_SECONDS) -> dict[str, object]:
    checks = [
        _check_tcp(ISOLATION_TCP_HOST, ISOLATION_TCP_PORT, timeout),
        _check_dns(ISOLATION_DNS_HOST, ISOLATION_DNS_PORT),
    ]
    return {
        "all_blocked": all(bool(check["blocked"]) for check in checks),
        "checks": checks,
    }


def wait_for_server(server_url: str, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    last_error = "no response"
    while time.monotonic() < deadline:
        try:
            with urlopen(f"{server_url}/health", timeout=2) as response:
                if response.status == 200:
                    return
        except OSError as exc:
            last_error = f"{type(exc).__name__}: {exc}"
        time.sleep(0.1)
    raise RuntimeError(f"server did not become healthy: {last_error}")


def _create_user(
    helpers: ModuleType,
    client: ApiClient,
    root: Path,
    username: str,
) -> Any:
    user_dir = root / username
    user_dir.mkdir()
    keystore = generate_keystore(
        username,
        helpers.KEYSTORE_PASSPHRASE,
        time_cost=1,
        memory_cost_kib=8192,
        parallelism=1,
        created_at=1,
    )
    unlocked = unlock_keystore(keystore, helpers.KEYSTORE_PASSPHRASE)
    keystore_path = user_dir / "keystore.json"
    save_keystore(keystore_path, keystore)
    session = helpers._register_user(client, username, keystore)
    session_path = user_dir / "sessions.json"
    SessionStore([session]).save(session_path)
    return helpers.UserState(
        username=username,
        keystore=keystore,
        unlocked=unlocked,
        session=session,
        keystore_path=keystore_path,
        session_path=session_path,
        tofu_path=user_dir / "tofu.json",
        counter_path=user_dir / "counters.json",
        replay_path=user_dir / "replay.json",
    )


def _pin_peers(users: dict[str, Any]) -> None:
    for username, peer in (("alice", "bob"), ("bob", "alice")):
        tofu = TofuStore()
        tofu.repin(PeerPublicKeys.from_keystore(users[peer].keystore))
        tofu.save(users[username].tofu_path)


def _start_bob_inbox(
    helpers: ModuleType,
    bob: Any,
    server_url: str,
    result: dict[str, Any],
    out: io.StringIO,
    err: io.StringIO,
) -> threading.Thread:
    def run_inbox() -> None:
        try:
            with (
                contextlib.redirect_stdout(out),
                contextlib.redirect_stderr(err),
                helpers._patched_cli_user(bob),
            ):
                result["exit_code"] = cli_main(
                    [
                        "inbox",
                        "--keystore",
                        str(bob.keystore_path),
                        "--server",
                        server_url,
                        "--once",
                    ]
                )
        except BaseException as exc:
            result["error"] = exc

    thread = threading.Thread(target=run_inbox, name="lab-bob-inbox", daemon=True)
    thread.start()
    return thread


def _send_message_with_retry(
    client: ApiClient,
    alice: Any,
    bob: Any,
    inbox_thread: threading.Thread,
    timeout: float,
) -> tuple[int, str]:
    peer_keys = PeerPublicKeys.from_keystore(bob.keystore)
    envelope = build_signed_envelope(
        keystore=alice.keystore,
        unlocked=alice.unlocked,
        peer_keys=peer_keys,
        plaintext=MESSAGE,
        counter=0,
    )
    deadline = time.monotonic() + timeout
    attempts = 0
    # Bob's inbox may still be connecting; retry recipient_offline briefly.
    while True:
        attempts += 1
        try:
            server_id = client.send_envelope(alice.session.token, "bob", envelope)
        except ApiError as exc:
            if exc.code != "recipient_offline" or time.monotonic() >= deadline:
                raise
            if not inbox_thread.is_alive():
                raise RuntimeError("bob inbox exited before message delivery") from None
            time.sleep(0.1)
            continue
        return attempts, server_id


def run_message_flow(
    server_url: str,
    log: Callable[[str], None],
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, object]:
    helpers = _attack_helpers()
    log("server: waiting for health")
    wait_for_server(server_url, timeout)
    log("server: ready")
    with tempfile.TemporaryDirectory(prefix="securechat-lab-") as temp_dir:
        root = Path(temp_dir)
        client = ApiClient(server_url)
        alice = _create_user(helpers, client, root, "alice")
        log("register: alice ok")
        bob = _create_user(helpers, client, root, "bob")
        log("register: bob ok")
        _pin_peers({"alice": alice, "bob": bob})
        log("fingerprints: alice<->bob pinned")

        inbox_out = io.StringIO()
        inbox_err = io.StringIO()
        inbox_result: dict[str, Any] = {}
        with patch("securechat.client.ws_connect", _ws_connect_without_compression):
            inbox_thread = _start_bob_inbox(
                helpers,
                bob,
                server_url,
                inbox_result,
                inbox_out,
                inbox_err,
            )
            log("inbox: bob started")

            attempts, server_id = _send_message_with_retry(
                client,
                alice,
                bob,
                inbox_thread,
                timeout,
            )
            log(f"send: alice -> bob delivered=true attempts={attempts}")

            inbox_thread.join(timeout=timeout)
        if inbox_thread.is_alive():
            raise TimeoutError("bob inbox did not exit after one message")
        if "error" in inbox_result:
            raise inbox_result["error"]
        exit_code = int(inbox_result.get("exit_code", -1))
        stdout = inbox_out.getvalue()
        stderr = inbox_err.getvalue()
        canary_received = CANARY in stdout
        expected_sender = f"alice: {MESSAGE}" in stdout
        stderr_clean = CANARY not in stderr
        log(f"inbox: bob exit_code={exit_code}")
        log(f"inbox: bob received canary={str(canary_received).lower()}")
        log(f"inbox: bob received expected sender={str(expected_sender).lower()}")
        log(f"inbox: bob stderr clean={str(stderr_clean).lower()}")
        if exit_code != 0 or not canary_received or not expected_sender or not stderr_clean:
            raise RuntimeError("bob inbox did not receive the expected lab message")
        return {
            "send_attempts": attempts,
            "server_id_present": bool(server_id),
            "inbox_exit_code": exit_code,
            "canary_received": canary_received,
            "expected_sender_received": expected_sender,
            "stderr_clean": stderr_clean,
        }


def ensure_lab_dir(output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    return output_dir


def run_lab(
    server_url: str,
    output_dir: Path,
    *,
    isolation_check: Callable[[], dict[str, object]] = check_isolation,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> bool:
    ensure_lab_dir(output_dir)
    events: list[str] = []

    def log(message: str) -> None:
        events.append(message)
        print(message, flush=True)

    passed = False
    try:
        log(f"server: {server_url}")
        try:
            report = isolation_check()
        except BaseException as exc:
            report = {
                "all_blocked": False,
                "checks": [],
                "error": f"{type(exc).__name__}: {_safe(str(exc))}",
            }
        (output_dir / "isolation.json").write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        checks = report.get("checks", [])
        if isinstance(checks, list):
            for check in checks:
                if isinstance(check, dict):
                    name = check.get("name", "unknown")
                    blocked = str(bool(check.get("blocked"))).lower()
                    log(f"isolation: {name} blocked={blocked}")
        all_blocked = bool(report.get("all_blocked"))
        log(f"isolation: all_blocked={str(all_blocked).lower()}")
        if not all_blocked:
            raise RuntimeError("isolation check failed: external network access was not blocked")
        run_message_flow(server_url, log, timeout=timeout)
        passed = True
    except BaseException as exc:
        log(f"error: {type(exc).__name__}: {_safe(str(exc))}")
    finally:
        log(f"result: {'PASS' if passed else 'FAIL'}")
        (output_dir / "runner.log").write_text("\n".join(events) + "\n", encoding="utf-8")
    return passed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", default=DEFAULT_SERVER_URL)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "results" / "lab")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_SECONDS)
    args = parser.parse_args(argv)
    return 0 if run_lab(args.server, args.output_dir, timeout=args.timeout) else 1


if __name__ == "__main__":
    sys.exit(main())

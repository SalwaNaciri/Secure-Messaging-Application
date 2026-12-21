"""Tests for CLI parsing, validation, and safe stubs (Issue #7)."""

from __future__ import annotations

from pathlib import Path

import pytest

from securechat.cli import (
    DEFAULT_SERVER_URL,
    EXIT_NOT_IMPLEMENTED,
    EXIT_USAGE,
    main,
    parse_args,
)
from securechat.keystore import default_keystore_path


def test_parse_init_defaults() -> None:
    args = parse_args(["init", "--username", "alice"])
    assert args.command == "init"
    assert args.username == "alice"
    assert args.keystore == default_keystore_path()


def test_parse_init_custom_keystore(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "key.json"
    args = parse_args(["init", "--username", "alice", "--keystore", str(path)])
    assert args.keystore == path


def test_parse_identity() -> None:
    args = parse_args(["identity"])
    assert args.command == "identity"
    assert args.keystore == default_keystore_path()


@pytest.mark.parametrize("command", ["register", "login"])
def test_parse_register_and_login(command: str) -> None:
    args = parse_args([command, "--username", "alice", "--server", "https://example.test:8443/"])
    assert args.command == command
    assert args.username == "alice"
    assert args.server == "https://example.test:8443"


def test_parse_send_and_inbox() -> None:
    send = parse_args(["send", "bob", "hello", "--server", DEFAULT_SERVER_URL])
    assert send.command == "send"
    assert send.recipient == "bob"
    assert send.message == "hello"
    assert send.server == DEFAULT_SERVER_URL

    inbox = parse_args(["inbox"])
    assert inbox.command == "inbox"
    assert inbox.server == DEFAULT_SERVER_URL


def test_parse_fingerprint() -> None:
    own = parse_args(["fingerprint"])
    assert own.command == "fingerprint"
    assert own.username is None
    assert own.reset is False

    contact = parse_args(["fingerprint", "bob", "--reset"])
    assert contact.username == "bob"
    assert contact.reset is True


@pytest.mark.parametrize(
    "argv",
    [
        ["init"],
        ["init", "--username", ""],
        ["init", "--username", "bad user"],
        ["init", "--username", "x" * 65],
        ["init", "--username", "alice", "--keystore", ""],
        ["register", "--username", "alice", "--server", "not-a-url"],
        ["login", "--username", "alice", "--server", "ftp://host"],
        ["send", "bad/user", "hello"],
        ["send", "bob", "   "],
        ["send", "bob"],
        ["fingerprint", "bad/user"],
    ],
)
def test_invalid_arguments_rejected(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        parse_args(argv)
    assert exc.value.code == EXIT_USAGE
    assert "usage:" in capsys.readouterr().err


def test_keystore_directory_validation(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        parse_args(["init", "--username", "alice", "--keystore", str(tmp_path)])
    assert exc.value.code == EXIT_USAGE
    assert "not a directory" in capsys.readouterr().err


def test_main_without_command_prints_help(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == EXIT_USAGE
    assert "usage:" in capsys.readouterr().err


def test_main_help_exits_cleanly(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    for command in ("init", "identity", "register", "login", "send", "inbox", "fingerprint"):
        assert command in out


def test_stub_does_not_write_keystore_or_echo_inputs(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = tmp_path / "keystore.json"
    code = main(["init", "--username", "alice", "--keystore", str(path)])
    err = capsys.readouterr().err
    assert code == EXIT_NOT_IMPLEMENTED
    assert "not implemented yet" in err
    assert "alice" not in err
    assert not path.exists()


def test_stub_never_logs_message_text(capsys: pytest.CaptureFixture[str]) -> None:
    secret_plaintext = "canary plaintext that must not be logged"
    code = main(["send", "bob", secret_plaintext])
    err = capsys.readouterr().err
    assert code == EXIT_NOT_IMPLEMENTED
    assert secret_plaintext not in err
    assert "not implemented yet" in err

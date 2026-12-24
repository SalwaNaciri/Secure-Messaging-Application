"""Tests for CLI parsing, validation, and safe stubs (Issue #7)."""

from __future__ import annotations

from pathlib import Path

import pytest

from securechat.cli import (
    DEFAULT_SERVER_URL,
    EXIT_ERROR,
    EXIT_OK,
    EXIT_USAGE,
    main,
    parse_args,
)
from securechat.keystore import default_keystore_path, load_keystore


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


def test_default_server_url_uses_plain_http() -> None:
    assert DEFAULT_SERVER_URL == "http://127.0.0.1:8443"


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


def test_init_and_identity_do_not_echo_passphrase_or_private_key(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    passphrase = "correct horse battery staple"
    prompts = iter([passphrase, passphrase])
    monkeypatch.setattr(
        "securechat.cli.getpass.getpass",
        lambda prompt="": next(prompts),
    )
    path = tmp_path / "keystore.json"
    code = main(["init", "--username", "alice", "--keystore", str(path)])
    created = capsys.readouterr()
    assert code == EXIT_OK
    assert path.exists()
    assert "username: alice" in created.out
    assert passphrase not in created.out + created.err

    keystore = load_keystore(path)
    assert keystore.rsa.private_key.ciphertext not in created.out

    code = main(["identity", "--keystore", str(path)])
    identity = capsys.readouterr()
    assert code == EXIT_OK
    assert "username: alice" in identity.out
    assert keystore.rsa.key_id in identity.out
    assert keystore.ed25519.key_id in identity.out
    assert keystore.rsa.private_key.ciphertext not in identity.out
    assert passphrase not in identity.out + identity.err


def test_init_rejects_mismatched_passphrases(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    prompts = iter(["first secret", "second secret"])
    monkeypatch.setattr(
        "securechat.cli.getpass.getpass",
        lambda prompt="": next(prompts),
    )
    path = tmp_path / "keystore.json"
    code = main(["init", "--username", "alice", "--keystore", str(path)])
    captured = capsys.readouterr()
    assert code == EXIT_ERROR
    assert not path.exists()
    assert "do not match" in captured.err
    assert "first secret" not in captured.out + captured.err
    assert "second secret" not in captured.out + captured.err


def test_init_rejects_empty_passphrase(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr("securechat.cli.getpass.getpass", lambda prompt="": "")
    path = tmp_path / "keystore.json"
    assert main(["init", "--username", "alice", "--keystore", str(path)]) == EXIT_ERROR
    assert not path.exists()
    assert "must not be empty" in capsys.readouterr().err


def test_init_refuses_to_overwrite_existing_keystore(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = tmp_path / "keystore.json"
    path.write_text("existing", encoding="utf-8")

    def fail_if_prompted(prompt: str = "") -> str:
        raise AssertionError("getpass should not be called")

    monkeypatch.setattr("securechat.cli.getpass.getpass", fail_if_prompted)
    assert main(["init", "--username", "alice", "--keystore", str(path)]) == EXIT_ERROR
    assert "already exists" in capsys.readouterr().err
    assert path.read_text(encoding="utf-8") == "existing"


def test_identity_missing_keystore_fails_safely(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    missing = tmp_path / "missing.json"
    assert main(["identity", "--keystore", str(missing)]) == EXIT_ERROR
    assert "could not load keystore" in capsys.readouterr().err


def test_send_error_never_logs_message_text(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    secret_plaintext = "canary plaintext that must not be logged"
    code = main(
        [
            "send",
            "bob",
            secret_plaintext,
            "--keystore",
            str(tmp_path / "missing.json"),
        ]
    )
    err = capsys.readouterr().err
    assert code == EXIT_ERROR
    assert secret_plaintext not in err
    assert "could not load keystore" in err

"""Tests for the server entrypoint options (issue #70)."""

from __future__ import annotations

import importlib

import pytest

server_main = importlib.import_module("securechat.server.__main__")


def test_parser_defaults_without_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SECURECHAT_HOST", raising=False)
    monkeypatch.delenv("SECURECHAT_PORT", raising=False)
    monkeypatch.delenv("SECURECHAT_LOG_LEVEL", raising=False)

    args = server_main.build_parser().parse_args([])
    assert args.host == "127.0.0.1"
    assert args.port == 8443
    assert args.log_level == "info"


def test_parser_reads_environment_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURECHAT_HOST", "0.0.0.0")
    monkeypatch.setenv("SECURECHAT_PORT", "9443")
    monkeypatch.setenv("SECURECHAT_LOG_LEVEL", "WARNING")

    args = server_main.build_parser().parse_args([])
    assert args.host == "0.0.0.0"
    assert args.port == 9443
    assert args.log_level == "warning"


def test_parser_cli_options_override_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURECHAT_HOST", "127.0.0.1")
    monkeypatch.setenv("SECURECHAT_PORT", "8443")
    monkeypatch.setenv("SECURECHAT_LOG_LEVEL", "error")

    args = server_main.build_parser().parse_args(
        ["--host", "0.0.0.0", "--port", "8444", "--log-level", "DEBUG"]
    )
    assert args.host == "0.0.0.0"
    assert args.port == 8444
    assert args.log_level == "debug"


@pytest.mark.parametrize("port", ["0", "65536", "-1", "not-a-port"])
def test_parser_rejects_invalid_port(port: str) -> None:
    with pytest.raises(SystemExit) as exc:
        server_main.build_parser().parse_args(["--port", port])
    assert exc.value.code == 2


def test_parser_rejects_empty_host() -> None:
    with pytest.raises(SystemExit) as exc:
        server_main.build_parser().parse_args(["--host", "  "])
    assert exc.value.code == 2


def test_main_passes_cli_options_to_uvicorn(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[object, dict[str, object]]] = []
    app = object()

    def fake_run(application: object, **kwargs: object) -> None:
        calls.append((application, kwargs))

    monkeypatch.setattr(server_main, "create_app", lambda: app)
    monkeypatch.setattr(server_main.uvicorn, "run", fake_run)

    server_main.main(["--host", "0.0.0.0", "--port", "9443", "--log-level", "debug"])

    assert calls == [(app, {"host": "0.0.0.0", "port": 9443, "log_level": "debug"})]

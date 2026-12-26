"""Tests for the isolated lab runner and its isolation checks (issues #70/#71)."""

from __future__ import annotations

import importlib.util
import json
import socket
import sys
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[1]
LAB_SCRIPT = ROOT / "scripts" / "lab_runner.py"
ATTACK_SCRIPT = ROOT / "scripts" / "run_attacks.py"


def _load_script(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise AssertionError(f"could not load script: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


lab_runner = _load_script("securechat_lab_runner", LAB_SCRIPT)
run_attacks = _load_script("securechat_run_attacks_for_lab", ATTACK_SCRIPT)


@pytest.fixture
def relay_server(tmp_path: Path) -> Iterator[object]:
    root = tmp_path / "relay"
    root.mkdir()
    server = run_attacks.RelayServer(root)
    server.start()
    try:
        yield server
    finally:
        server.stop()


class _FakeConnection:
    def close(self) -> None:
        pass


def test_check_isolation_reports_blocked_when_tcp_and_dns_fail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_tcp(*args: object, **kwargs: object) -> object:
        raise OSError("Network is unreachable")

    def fail_dns(*args: object, **kwargs: object) -> object:
        raise socket.gaierror(-3, "Temporary failure in name resolution")

    monkeypatch.setattr(lab_runner.socket, "create_connection", fail_tcp)
    monkeypatch.setattr(lab_runner.socket, "getaddrinfo", fail_dns)

    report = lab_runner.check_isolation(timeout=0.1)

    assert report["all_blocked"] is True
    checks = {check["name"]: check for check in report["checks"]}
    assert checks["tcp_1.1.1.1:443"]["blocked"] is True
    assert checks["dns_example.com:443"]["blocked"] is True
    assert "OSError" in checks["tcp_1.1.1.1:443"]["detail"]
    assert "gaierror" in checks["dns_example.com:443"]["detail"]


def test_check_isolation_detects_external_access(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        lab_runner.socket,
        "create_connection",
        lambda *args, **kwargs: _FakeConnection(),
    )
    monkeypatch.setattr(
        lab_runner.socket,
        "getaddrinfo",
        lambda *args, **kwargs: [("AF_INET", "SOCK_STREAM", 6, "", ("127.0.0.1", 443))],
    )

    report = lab_runner.check_isolation(timeout=0.1)

    assert report["all_blocked"] is False
    checks = {check["name"]: check for check in report["checks"]}
    assert checks["tcp_1.1.1.1:443"]["blocked"] is False
    assert checks["dns_example.com:443"]["blocked"] is False
    assert "connection succeeded" in checks["tcp_1.1.1.1:443"]["detail"]
    assert "resolution succeeded" in checks["dns_example.com:443"]["detail"]


def test_run_lab_end_to_end_writes_safe_reports(
    relay_server: object,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    output_dir = tmp_path / "lab"
    isolation = {
        "all_blocked": True,
        "checks": [
            {
                "name": "tcp_1.1.1.1:443",
                "kind": "tcp",
                "target": "1.1.1.1:443",
                "blocked": True,
                "detail": "OSError: Network is unreachable",
            },
            {
                "name": "dns_example.com:443",
                "kind": "dns",
                "target": "example.com:443",
                "blocked": True,
                "detail": "gaierror: Temporary failure in name resolution",
            },
        ],
    }

    assert (
        lab_runner.run_lab(
            relay_server.url,
            output_dir,
            isolation_check=lambda: isolation,
            timeout=10,
        )
        is True
    )

    log = (output_dir / "runner.log").read_text(encoding="utf-8")
    assert "result: PASS" in log
    assert "isolation: tcp_1.1.1.1:443 blocked=true" in log
    assert "isolation: dns_example.com:443 blocked=true" in log
    assert "isolation: all_blocked=true" in log
    assert "register: alice ok" in log
    assert "register: bob ok" in log
    assert "fingerprints: alice<->bob pinned" in log
    assert "send: alice -> bob delivered=true" in log
    assert "inbox: bob received canary=true" in log
    assert "inbox: bob received expected sender=true" in log
    assert lab_runner.CANARY not in log
    assert run_attacks.KEYSTORE_PASSPHRASE not in log
    assert run_attacks.SERVER_PASSWORD not in log

    report = json.loads((output_dir / "isolation.json").read_text(encoding="utf-8"))
    assert report["all_blocked"] is True
    assert len(report["checks"]) == 2
    assert lab_runner.CANARY not in json.dumps(report)

    captured = capsys.readouterr()
    assert lab_runner.CANARY not in captured.out
    assert lab_runner.CANARY not in captured.err


def test_run_lab_fails_when_isolation_is_not_blocked(tmp_path: Path) -> None:
    output_dir = tmp_path / "lab"
    isolation = {
        "all_blocked": False,
        "checks": [
            {
                "name": "tcp_1.1.1.1:443",
                "kind": "tcp",
                "target": "1.1.1.1:443",
                "blocked": False,
                "detail": "connection succeeded",
            }
        ],
    }

    assert (
        lab_runner.run_lab(
            "http://127.0.0.1:1",
            output_dir,
            isolation_check=lambda: isolation,
            timeout=0.1,
        )
        is False
    )

    log = (output_dir / "runner.log").read_text(encoding="utf-8")
    assert "isolation: tcp_1.1.1.1:443 blocked=false" in log
    assert "isolation: all_blocked=false" in log
    assert "error: RuntimeError: isolation check failed" in log
    assert "result: FAIL" in log
    report = json.loads((output_dir / "isolation.json").read_text(encoding="utf-8"))
    assert report["all_blocked"] is False


def test_main_returns_nonzero_when_lab_fails(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(lab_runner, "run_lab", lambda *args, **kwargs: False)
    assert lab_runner.main(["--server", "http://server:8443", "--output-dir", str(tmp_path)]) == 1

"""Tests for the one-command isolated lab runner."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "run_lab.py"


def _load_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("securechat_run_lab", SCRIPT_PATH)
    if spec is None or spec.loader is None:
        raise AssertionError("could not load run_lab script")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


run_lab = _load_script()


def _write_success_evidence(output_dir: Path, run_id: str) -> None:
    (output_dir / f"capture-{run_id}.pcap").write_bytes(b"pcap")
    (output_dir / "runner.log").write_text(
        "isolation: all_blocked=true\ninbox: bob received canary=true\nresult: PASS\n",
        encoding="utf-8",
    )
    (output_dir / "isolation.json").write_text(
        json.dumps({"all_blocked": True, "checks": []}) + "\n",
        encoding="utf-8",
    )


def _write_analysis(output_dir: Path, *, result: str = "PASS", canary_found: bool = False) -> None:
    (output_dir / "analysis.json").write_text(
        json.dumps(
            {
                "result": result,
                "canary_found": canary_found,
                "packets_total": 10,
                "packets_server_client": 10,
                "tls": "off",
                "visible_metadata": {
                    "http_requests": ["POST /register", "POST /login", "GET /ws"],
                    "websocket_upgrades": 1,
                },
                "visible_secrets": {
                    "classification": "synthetic",
                    "password_fields": {"unique_values": ["synthetic-password"]},
                    "session_tokens": {"unique_values": ["synthetic-token"]},
                },
                "failures": [] if result == "PASS" else ["canary found in clear text"],
            }
        )
        + "\n",
        encoding="utf-8",
    )


def _is_compose(args: list[str]) -> bool:
    return args[:2] == ["docker", "compose"]


def _is_client_up(args: list[str]) -> bool:
    return _is_compose(args) and "up" in args and "--exit-code-from" in args


def _is_capture_up(args: list[str]) -> bool:
    return _is_compose(args) and "up" in args and args[-2:] == ["server", "capture"]


def _is_logs(args: list[str]) -> bool:
    return _is_compose(args) and "logs" in args


def test_run_lab_success_waits_for_capture_then_runs_client_analyzer_and_tears_down(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    calls: list[tuple[list[str], dict[str, str] | None]] = []

    def fake_run(
        args: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: float | None = None,
        capture: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        calls.append((args, env))
        if _is_logs(args):
            return subprocess.CompletedProcess(args, 0, f"{run_lab.CAPTURE_READY_MARKER}\n", "")
        if _is_client_up(args):
            _write_success_evidence(tmp_path, "test-run")
        elif args[0] == sys.executable:
            _write_analysis(tmp_path)
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(run_lab, "_run", fake_run)

    assert run_lab.run_lab(tmp_path, run_id="test-run") is True

    capture_up_args, capture_up_env = calls[0]
    assert capture_up_args[:3] == ["docker", "compose", "--profile"]
    assert _is_capture_up(capture_up_args)
    assert "--build" in capture_up_args
    assert "-d" in capture_up_args
    assert capture_up_env is not None
    assert capture_up_env["LAB_RUN_ID"] == "test-run"
    logs_index = next(i for i, (args, _) in enumerate(calls) if _is_logs(args))
    client_index = next(i for i, (args, _) in enumerate(calls) if _is_client_up(args))
    analyzer_index = next(i for i, (args, _) in enumerate(calls) if args[0] == sys.executable)
    assert logs_index < client_index < analyzer_index
    client_args = calls[client_index][0]
    assert "--no-deps" in client_args
    assert "--abort-on-container-exit" in client_args
    assert "--exit-code-from" in client_args
    assert client_args[-2:] == ["client", "client"]
    analyzer_args = calls[analyzer_index][0]
    assert analyzer_args[1] == str(run_lab.ANALYZE_SCRIPT)
    assert calls[-1][0][-3:] == ["down", "-v", "--remove-orphans"]
    assert (tmp_path / "capture-test-run.pcap").is_file()
    assert (tmp_path / "analysis.json").is_file()


def test_run_lab_fails_when_capture_never_becomes_ready(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    calls: list[list[str]] = []

    def fake_run(
        args: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: float | None = None,
        capture: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        if _is_logs(args):
            return subprocess.CompletedProcess(args, 0, "tcpdump: starting\n", "")
        if _is_client_up(args):
            raise AssertionError("client started before capture was ready")
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(run_lab, "_run", fake_run)
    monkeypatch.setattr(run_lab, "READY_POLL_SECONDS", 0)

    assert run_lab.run_lab(tmp_path, run_id="test-run", timeout=0.01) is False
    assert not any(_is_client_up(args) for args in calls)
    assert not any(args[0] == sys.executable for args in calls)
    assert calls[-1][-3:] == ["down", "-v", "--remove-orphans"]


def test_run_lab_fails_when_isolation_is_not_blocked_and_still_tears_down(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    calls: list[list[str]] = []

    def fake_run(
        args: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: float | None = None,
        capture: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        if _is_logs(args):
            return subprocess.CompletedProcess(args, 0, f"{run_lab.CAPTURE_READY_MARKER}\n", "")
        if _is_client_up(args):
            _write_success_evidence(tmp_path, "test-run")
            (tmp_path / "isolation.json").write_text(
                json.dumps({"all_blocked": False, "checks": []}) + "\n",
                encoding="utf-8",
            )
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(run_lab, "_run", fake_run)

    assert run_lab.run_lab(tmp_path, run_id="test-run") is False
    assert not any(args[0] == sys.executable for args in calls)
    assert calls[-1][-3:] == ["down", "-v", "--remove-orphans"]


def test_run_lab_fails_when_canary_is_not_delivered(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    calls: list[list[str]] = []

    def fake_run(
        args: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: float | None = None,
        capture: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        if _is_logs(args):
            return subprocess.CompletedProcess(args, 0, f"{run_lab.CAPTURE_READY_MARKER}\n", "")
        if _is_client_up(args):
            _write_success_evidence(tmp_path, "test-run")
            (tmp_path / "runner.log").write_text(
                "isolation: all_blocked=true\nresult: FAIL\n",
                encoding="utf-8",
            )
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(run_lab, "_run", fake_run)

    assert run_lab.run_lab(tmp_path, run_id="test-run") is False
    assert not any(args[0] == sys.executable for args in calls)
    assert calls[-1][-3:] == ["down", "-v", "--remove-orphans"]


def test_run_lab_fails_when_analyzer_finds_canary(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    def fake_run(
        args: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: float | None = None,
        capture: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        if _is_logs(args):
            return subprocess.CompletedProcess(args, 0, f"{run_lab.CAPTURE_READY_MARKER}\n", "")
        if _is_client_up(args):
            _write_success_evidence(tmp_path, "test-run")
            return subprocess.CompletedProcess(args, 0, "", "")
        if args[0] == sys.executable:
            _write_analysis(tmp_path, result="FAIL", canary_found=True)
            return subprocess.CompletedProcess(args, 1, "", "")
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(run_lab, "_run", fake_run)

    assert run_lab.run_lab(tmp_path, run_id="test-run") is False


def test_cleanup_removes_only_generated_files_and_keeps_directory(tmp_path: Path) -> None:
    output_dir = tmp_path / "lab"
    output_dir.mkdir()
    (output_dir / "capture-old.pcap").write_bytes(b"old")
    (output_dir / "runner.log").write_text("old", encoding="utf-8")
    (output_dir / "isolation.json").write_text("{}", encoding="utf-8")
    (output_dir / "analysis.json").write_text("{}", encoding="utf-8")
    (output_dir / "keep.txt").write_text("keep", encoding="utf-8")

    run_lab.cleanup_generated_files(output_dir)

    assert output_dir.is_dir()
    assert (output_dir / "keep.txt").is_file()
    assert not (output_dir / "capture-old.pcap").exists()
    assert not (output_dir / "runner.log").exists()
    assert not (output_dir / "isolation.json").exists()
    assert not (output_dir / "analysis.json").exists()


def test_main_rejects_unsafe_run_id(tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as exc:
        run_lab.main(["--output-dir", str(tmp_path), "--run-id", "../escape"])
    assert exc.value.code == 2

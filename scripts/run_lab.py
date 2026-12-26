"""Run the complete isolated Docker lab and analyze its traffic capture.

The script builds and starts the tls-off server and capture services first,
waits until tcpdump reports that it is listening, then starts the client
container so the capture contains the full HTTP and WebSocket flow. It runs
the capture analyzer, verifies the evidence, and always tears the lab down.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT_DIR = ROOT / "results" / "lab"
DEFAULT_RUN_ID = "tls-off"
DEFAULT_TIMEOUT_SECONDS = 300.0
ANALYZER_TIMEOUT_SECONDS = 60.0
CANARY = "CANARY-LAB-7c2e"
ANALYZE_SCRIPT = ROOT / "scripts" / "analyze_capture.py"
CAPTURE_READY_MARKER = "capture: listening on port 8443"
READY_POLL_SECONDS = 0.2
RUN_ID_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
GENERATED_NAMES = ("runner.log", "isolation.json", "analysis.json")


def _compose(*args: str) -> list[str]:
    return ["docker", "compose", "--profile", "tls-off", *args]


def _run(
    args: list[str],
    *,
    env: dict[str, str] | None = None,
    timeout: float | None = None,
    capture: bool = False,
) -> subprocess.CompletedProcess[str]:
    if not capture:
        print("+", " ".join(args), flush=True)
    return subprocess.run(
        args,
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=capture,
        check=False,
        timeout=timeout,
    )


def _capture_is_ready(env: dict[str, str]) -> bool:
    logs = _run(
        _compose("logs", "--no-color", "capture"),
        env=env,
        timeout=ANALYZER_TIMEOUT_SECONDS,
        capture=True,
    )
    if logs.returncode != 0:
        return False
    output = (logs.stdout or "") + (logs.stderr or "")
    return CAPTURE_READY_MARKER in output


def _wait_for_capture(env: dict[str, str], timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _capture_is_ready(env):
            return True
        time.sleep(READY_POLL_SECONDS)
    return False


def ensure_lab_dir(output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    return output_dir


def cleanup_generated_files(output_dir: Path) -> None:
    """Remove stale generated evidence files, but never the lab directory."""
    for path in output_dir.glob("capture-*.pcap"):
        if path.is_file() or path.is_symlink():
            path.unlink()
    for name in GENERATED_NAMES:
        path = output_dir / name
        if path.is_file() or path.is_symlink():
            path.unlink()


def _lab_env(output_dir: Path, run_id: str) -> dict[str, str]:
    env = os.environ.copy()
    env["LAB_RUN_ID"] = run_id
    if output_dir.resolve() == DEFAULT_OUTPUT_DIR.resolve():
        env["LAB_RESULTS_DIR"] = "./results/lab"
    else:
        env["LAB_RESULTS_DIR"] = output_dir.resolve().as_posix()
    return env


def _display_path(path: Path) -> str:
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return str(path)


def _validate_evidence(
    pcap_path: Path,
    runner_log: Path,
    isolation_path: Path,
) -> str | None:
    if not pcap_path.is_file() or pcap_path.stat().st_size == 0:
        return f"capture pcap is missing or empty: {pcap_path}"
    if not runner_log.is_file():
        return f"runner log is missing: {runner_log}"
    if not isolation_path.is_file():
        return f"isolation report is missing: {isolation_path}"
    try:
        isolation = json.loads(isolation_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return f"could not read isolation report: {type(exc).__name__}: {exc}"
    if not isinstance(isolation, dict):
        return "isolation report is not a JSON object"
    if isolation.get("all_blocked") is not True:
        return "isolation check failed: all_blocked is not true"
    try:
        log_text = runner_log.read_text(encoding="utf-8")
    except OSError as exc:
        return f"could not read runner log: {type(exc).__name__}: {exc}"
    if "result: PASS" not in log_text:
        return "runner did not report PASS"
    if "isolation: all_blocked=true" not in log_text:
        return "runner did not confirm network isolation"
    if "inbox: bob received canary=true" not in log_text:
        return "canary was not delivered to bob"
    return None


def _validate_analysis(report: object) -> str | None:
    if not isinstance(report, dict):
        return "analysis report is not a JSON object"
    if report.get("result") != "PASS":
        return f"capture analysis failed: {report.get('failures')}"
    if report.get("canary_found") is not False:
        return "canary found in clear text"
    try:
        packets_total = int(report.get("packets_total", 0))
        packets_server_client = int(report.get("packets_server_client", 0))
    except (TypeError, ValueError):
        return "analysis report has invalid packet counts"
    if packets_total <= 0:
        return "empty capture"
    if packets_server_client <= 0:
        return "no server-client packets"
    if report.get("tls") != "off":
        return f"unexpected TLS state: {report.get('tls')}"
    metadata = report.get("visible_metadata")
    if not isinstance(metadata, dict):
        return "analysis report is missing visible_metadata"
    requests = metadata.get("http_requests")
    if not isinstance(requests, list):
        return "analysis report is missing HTTP request lines"
    if "POST /register" not in requests or "POST /login" not in requests:
        return "capture is missing the HTTP register/login flow"
    try:
        upgrades = int(metadata.get("websocket_upgrades", 0))
    except (TypeError, ValueError):
        return "analysis report has an invalid websocket_upgrades count"
    if upgrades <= 0:
        return "capture is missing the WebSocket upgrade"
    secrets = report.get("visible_secrets")
    if not isinstance(secrets, dict):
        return "analysis report is missing visible_secrets"
    if secrets.get("classification") != "synthetic":
        return "visible credentials are not classified as synthetic"
    password_fields = secrets.get("password_fields")
    session_tokens = secrets.get("session_tokens")
    if not isinstance(password_fields, dict) or not password_fields.get("unique_values"):
        return "synthetic password is not reported as visible"
    if not isinstance(session_tokens, dict) or not session_tokens.get("unique_values"):
        return "synthetic session token is not reported as visible"
    return None


def run_lab(
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    *,
    run_id: str = DEFAULT_RUN_ID,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> bool:
    output_dir = ensure_lab_dir(output_dir)
    cleanup_generated_files(output_dir)
    pcap_path = output_dir / f"capture-{run_id}.pcap"
    runner_log = output_dir / "runner.log"
    isolation_path = output_dir / "isolation.json"
    analysis_path = output_dir / "analysis.json"
    env = _lab_env(output_dir, run_id)
    result = False
    try:
        capture_up = _run(
            _compose("up", "--build", "-d", "server", "capture"),
            env=env,
            timeout=timeout,
        )
        if capture_up.returncode != 0:
            print(
                f"FAIL: docker compose up server/capture failed with exit code "
                f"{capture_up.returncode}",
                file=sys.stderr,
            )
        elif not _wait_for_capture(env, timeout):
            print("FAIL: capture did not report tcpdump listening before timeout", file=sys.stderr)
        else:
            up = _run(
                _compose(
                    "up",
                    "--no-deps",
                    "--abort-on-container-exit",
                    "--exit-code-from",
                    "client",
                    "client",
                ),
                env=env,
                timeout=timeout,
            )
            if up.returncode != 0:
                print(
                    f"FAIL: docker compose up client failed with exit code {up.returncode}",
                    file=sys.stderr,
                )
            else:
                evidence_error = _validate_evidence(pcap_path, runner_log, isolation_path)
                if evidence_error is not None:
                    print(f"FAIL: {evidence_error}", file=sys.stderr)
                else:
                    analysis = _run(
                        [
                            sys.executable,
                            str(ANALYZE_SCRIPT),
                            "--pcap",
                            _display_path(pcap_path),
                            "--canary",
                            CANARY,
                            "--output",
                            _display_path(analysis_path),
                        ],
                        timeout=ANALYZER_TIMEOUT_SECONDS,
                    )
                    if analysis.returncode != 0:
                        print(
                            f"FAIL: capture analysis failed with exit code {analysis.returncode}",
                            file=sys.stderr,
                        )
                    else:
                        try:
                            report = json.loads(analysis_path.read_text(encoding="utf-8"))
                        except (OSError, json.JSONDecodeError) as exc:
                            print(
                                f"FAIL: could not read analysis report: "
                                f"{type(exc).__name__}: {exc}",
                                file=sys.stderr,
                            )
                        else:
                            analysis_error = _validate_analysis(report)
                            if analysis_error is not None:
                                print(f"FAIL: {analysis_error}", file=sys.stderr)
                            else:
                                result = True
                                print(f"PASS: lab evidence written to {output_dir}")
    except (OSError, TypeError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"FAIL: {type(exc).__name__}: {exc}", file=sys.stderr)
    finally:
        try:
            down = _run(
                _compose("down", "-v", "--remove-orphans"),
                timeout=ANALYZER_TIMEOUT_SECONDS,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            print(f"FAIL: docker compose down failed: {type(exc).__name__}: {exc}", file=sys.stderr)
            result = False
        else:
            if down.returncode != 0:
                print(
                    f"FAIL: docker compose down failed with exit code {down.returncode}",
                    file=sys.stderr,
                )
                result = False
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--run-id", default=DEFAULT_RUN_ID)
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_SECONDS)
    args = parser.parse_args(argv)
    if RUN_ID_RE.fullmatch(args.run_id) is None:
        parser.error("--run-id must contain only letters, digits, '.', '_' or '-'")
    return 0 if run_lab(args.output_dir, run_id=args.run_id, timeout=args.timeout) else 1


if __name__ == "__main__":
    sys.exit(main())

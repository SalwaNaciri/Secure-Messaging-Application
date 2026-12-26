"""Build and smoke-test the isolated lab server container (issues #70/#71).

This script starts only the tls-off server service via Docker Compose, waits
for its container healthcheck on /health, and always tears the lab down.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _compose(*args: str) -> list[str]:
    return ["docker", "compose", "--profile", "tls-off", *args]


def _run(args: list[str], *, capture: bool = False) -> subprocess.CompletedProcess[str]:
    print("+", " ".join(args), flush=True)
    return subprocess.run(
        args,
        cwd=ROOT,
        text=True,
        capture_output=capture,
        check=False,
    )


def _container_id() -> str | None:
    result = _run(_compose("ps", "-q", "server"), capture=True)
    if result.returncode != 0:
        return None
    value = result.stdout.strip().splitlines()
    return value[0].strip() if value else None


def _health_status(container_id: str) -> str:
    result = _run(
        [
            "docker",
            "inspect",
            "--format",
            "{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}",
            container_id,
        ],
        capture=True,
    )
    if result.returncode != 0:
        return "unknown"
    return result.stdout.strip()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--timeout",
        type=float,
        default=90.0,
        help="seconds to wait for the server healthcheck (default: 90)",
    )
    args = parser.parse_args(argv)

    config = _run(_compose("config", "--quiet"), capture=True)
    if config.returncode != 0:
        if config.stderr:
            print(config.stderr.strip(), file=sys.stderr)
        print("FAIL: docker compose configuration is invalid", file=sys.stderr)
        return 1

    try:
        up = _run(_compose("up", "--build", "-d", "server"))
        if up.returncode != 0:
            print("FAIL: could not start the server service", file=sys.stderr)
            return 1

        deadline = time.monotonic() + args.timeout
        status = "unknown"
        while time.monotonic() < deadline:
            container_id = _container_id()
            if container_id is not None:
                status = _health_status(container_id)
                if status == "healthy":
                    print("PASS: server container is healthy on /health")
                    return 0
                if status == "unhealthy":
                    break
            time.sleep(1.0)

        print(f"FAIL: server healthcheck did not pass (last status: {status})", file=sys.stderr)
        _run(_compose("logs", "--no-color", "server"))
        return 1
    finally:
        down = _run(_compose("down", "-v", "--remove-orphans"))
        if down.returncode != 0:
            print("WARNING: docker compose down failed", file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main())

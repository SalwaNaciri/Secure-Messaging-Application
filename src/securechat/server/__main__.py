"""Run the relay server: ``python -m securechat.server``.

Host, port and log level can be passed as options or through
SECURECHAT_HOST / SECURECHAT_PORT / SECURECHAT_LOG_LEVEL. TLS is configured
in #36; until then this listens on plain HTTP and must only be used locally or
inside the isolated lab network.
"""

from __future__ import annotations

import argparse
import os
from collections.abc import Sequence

import uvicorn

from securechat.server.app import create_app

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8443
DEFAULT_LOG_LEVEL = "info"
LOG_LEVELS = ("critical", "error", "warning", "info", "debug", "trace")


def _port(value: str) -> int:
    try:
        port = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("port must be an integer") from None
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be between 1 and 65535")
    return port


def _host(value: str) -> str:
    if not value.strip():
        raise argparse.ArgumentTypeError("host must not be empty")
    return value


def _log_level(value: str) -> str:
    normalized = value.lower()
    if normalized not in LOG_LEVELS:
        raise argparse.ArgumentTypeError("log level must be one of: " + ", ".join(LOG_LEVELS))
    return normalized


def _env_port() -> int:
    raw = os.getenv("SECURECHAT_PORT")
    if raw is None:
        return DEFAULT_PORT
    return _port(raw)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="securechat.server",
        description="Run the SecureChat relay server.",
    )
    parser.add_argument(
        "--host",
        type=_host,
        default=os.getenv("SECURECHAT_HOST", DEFAULT_HOST),
        help="address to bind (default: SECURECHAT_HOST or 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=_port,
        default=_env_port(),
        help="port to listen on (default: SECURECHAT_PORT or 8443)",
    )
    parser.add_argument(
        "--log-level",
        type=_log_level,
        default=os.getenv("SECURECHAT_LOG_LEVEL", DEFAULT_LOG_LEVEL).lower(),
        help="uvicorn log level (default: SECURECHAT_LOG_LEVEL or info)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    uvicorn.run(
        create_app(),
        host=args.host,
        port=args.port,
        log_level=args.log_level,
    )


if __name__ == "__main__":
    main()

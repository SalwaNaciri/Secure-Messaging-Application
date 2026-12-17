"""Command-line skeleton for the secure messaging client (Issue #7).

The subcommands are stubs wired to later issues. Passphrases will be prompted
interactively (never accepted as command-line arguments) and sensitive key
material or plaintext is never logged.
"""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from urllib.parse import urlparse

from securechat.keystore import default_keystore_path

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_NOT_IMPLEMENTED = 3

DEFAULT_SERVER_URL = "https://127.0.0.1:8443"

_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")

_STUB_ISSUES: dict[str, str] = {
    "init": "#8",
    "identity": "#8",
    "register": "#13",
    "login": "#13",
    "send": "#9, #10, #13, #15",
    "inbox": "#13, #15, #16",
    "fingerprint": "#14",
}


def _username_type(value: str) -> str:
    if _USERNAME_RE.fullmatch(value) is None:
        raise argparse.ArgumentTypeError("username must match [A-Za-z0-9_.-]{1,64}")
    return value


def _keystore_path_type(value: str) -> Path:
    if not value:
        raise argparse.ArgumentTypeError("keystore path must not be empty")
    path = Path(value).expanduser()
    if path.exists() and path.is_dir():
        raise argparse.ArgumentTypeError("keystore path must be a file path, not a directory")
    return path


def _server_url_type(value: str) -> str:
    parsed = urlparse(value)
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise argparse.ArgumentTypeError("server URL must be http(s)://host[:port]")
    return value.rstrip("/")


def _non_empty_text(value: str) -> str:
    if not value.strip():
        raise argparse.ArgumentTypeError("message must not be empty")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="securechat",
        description=(
            "End-to-end encrypted messaging client. "
            "Passphrases are prompted interactively and are never passed as arguments."
        ),
    )
    parser.add_argument("--version", action="version", version="securechat 0.1.0")

    subparsers = parser.add_subparsers(dest="command", metavar="<command>")

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--keystore",
        type=_keystore_path_type,
        default=default_keystore_path(),
        metavar="PATH",
        help="path to the encrypted keystore file",
    )

    init_parser = subparsers.add_parser(
        "init",
        parents=[common],
        help="create a new encrypted local keystore (wires into #8)",
    )
    init_parser.add_argument("--username", required=True, type=_username_type)

    subparsers.add_parser(
        "identity",
        parents=[common],
        help="show non-secret local identity metadata (wires into #8)",
    )

    register_parser = subparsers.add_parser(
        "register",
        parents=[common],
        help="register an account and publish public keys (wires into #13)",
    )
    register_parser.add_argument("--username", required=True, type=_username_type)
    register_parser.add_argument(
        "--server",
        type=_server_url_type,
        default=DEFAULT_SERVER_URL,
        metavar="URL",
    )

    login_parser = subparsers.add_parser(
        "login",
        parents=[common],
        help="authenticate against the server (wires into #13)",
    )
    login_parser.add_argument("--username", required=True, type=_username_type)
    login_parser.add_argument(
        "--server",
        type=_server_url_type,
        default=DEFAULT_SERVER_URL,
        metavar="URL",
    )

    send_parser = subparsers.add_parser(
        "send",
        parents=[common],
        help="encrypt, sign, and send a message (wires into #9, #10, #13, #15)",
    )
    send_parser.add_argument("recipient", type=_username_type)
    send_parser.add_argument("message", type=_non_empty_text)
    send_parser.add_argument(
        "--server",
        type=_server_url_type,
        default=DEFAULT_SERVER_URL,
        metavar="URL",
    )

    inbox_parser = subparsers.add_parser(
        "inbox",
        parents=[common],
        help="verify, decrypt, and display inbox messages (wires into #13, #15, #16)",
    )
    inbox_parser.add_argument(
        "--server",
        type=_server_url_type,
        default=DEFAULT_SERVER_URL,
        metavar="URL",
    )

    fingerprint_parser = subparsers.add_parser(
        "fingerprint",
        parents=[common],
        help="show or verify a contact fingerprint / TOFU state (wires into #14)",
    )
    fingerprint_parser.add_argument("username", nargs="?", type=_username_type)
    fingerprint_parser.add_argument(
        "--reset",
        action="store_true",
        help="explicitly reset a TOFU pin after a key change",
    )
    fingerprint_parser.add_argument(
        "--server",
        type=_server_url_type,
        default=DEFAULT_SERVER_URL,
        metavar="URL",
    )

    return parser


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    return build_parser().parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help(sys.stderr)
        return EXIT_USAGE
    issue = _STUB_ISSUES[args.command]
    print(
        f"error: '{args.command}' is not implemented yet (wired in {issue})",
        file=sys.stderr,
    )
    return EXIT_NOT_IMPLEMENTED


__all__ = [
    "DEFAULT_SERVER_URL",
    "EXIT_NOT_IMPLEMENTED",
    "EXIT_OK",
    "EXIT_USAGE",
    "build_parser",
    "main",
    "parse_args",
]

"""Command-line interface for the secure messaging client.

Identity/keystore setup, server authentication, key publication, message
sending, live verified inbox display, and fingerprint/TOFU flows (local key
files or server lookup) are implemented. Passphrases and server passwords are
prompted interactively (never accepted as command-line arguments) and
sensitive key material, passwords, plaintext, or session tokens are never
logged.
"""

from __future__ import annotations

import argparse
import getpass
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from urllib.parse import urlparse

from securechat.client import ApiClient, ClientError, validate_register_username
from securechat.counters import CounterError, CounterStore, default_counter_path
from securechat.fingerprints import FingerprintError, PeerPublicKeys
from securechat.inbox import InboxProcessor, InboxRejection, InboxStateError
from securechat.key_exchange import KeyExchangeError, server_key_payload
from securechat.keystore import (
    Keystore,
    KeystoreError,
    default_keystore_path,
    generate_keystore,
    load_keystore,
    save_keystore,
    unlock_keystore,
)
from securechat.replay import ReplayGuard, ReplayStateError, default_replay_path
from securechat.sending import OutboundMessageError, build_signed_envelope
from securechat.session import Session, SessionError, SessionStore, default_session_path
from securechat.tofu import TofuError, TofuMismatchError, TofuStore, default_tofu_path

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_NOT_IMPLEMENTED = 3

DEFAULT_SERVER_URL = "http://127.0.0.1:8443"
MAX_PUBLIC_KEYS_FILE_BYTES = 1024 * 1024

_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")

_STUB_ISSUES: dict[str, str] = {}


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


def _public_keys_path_type(value: str) -> Path:
    if not value:
        raise argparse.ArgumentTypeError("public-keys path must not be empty")
    path = Path(value).expanduser()
    if path.exists() and path.is_dir():
        raise argparse.ArgumentTypeError("public-keys path must be a file path, not a directory")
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
        help="create a new encrypted local keystore",
    )
    init_parser.add_argument("--username", required=True, type=_username_type)

    subparsers.add_parser(
        "identity",
        parents=[common],
        help="show non-secret local identity metadata",
    )

    register_parser = subparsers.add_parser(
        "register",
        parents=[common],
        help="register an account, publish public keys, and log in",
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
        help="authenticate against the server",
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
        help="encrypt, sign, and send a message to a pinned contact",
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
        help="verify, decrypt, and display incoming messages",
    )
    inbox_parser.add_argument(
        "--server",
        type=_server_url_type,
        default=DEFAULT_SERVER_URL,
        metavar="URL",
    )
    inbox_parser.add_argument(
        "--once",
        action="store_true",
        help="process one incoming message frame and exit",
    )

    fingerprint_parser = subparsers.add_parser(
        "fingerprint",
        parents=[common],
        help="show your fingerprint or verify a contact fingerprint with TOFU",
    )
    fingerprint_parser.add_argument("username", nargs="?", type=_username_type)
    fingerprint_parser.add_argument(
        "--public-keys",
        type=_public_keys_path_type,
        metavar="FILE",
        help="contact public-keys JSON file used to compute and verify the fingerprint",
    )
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


def _cmd_init(args: argparse.Namespace) -> int:
    path: Path = args.keystore
    if path.exists():
        print(f"error: keystore already exists: {path}", file=sys.stderr)
        return EXIT_ERROR
    try:
        passphrase = getpass.getpass("New keystore passphrase: ")
        confirmation = getpass.getpass("Confirm keystore passphrase: ")
    except (EOFError, KeyboardInterrupt):
        print("error: passphrase prompt cancelled", file=sys.stderr)
        return EXIT_ERROR
    if not passphrase:
        print("error: passphrase must not be empty", file=sys.stderr)
        return EXIT_ERROR
    if passphrase != confirmation:
        print("error: passphrases do not match", file=sys.stderr)
        return EXIT_ERROR
    try:
        keystore = generate_keystore(args.username, passphrase)
        saved_path = save_keystore(path, keystore)
    except (KeystoreError, OSError) as exc:
        print(f"error: could not create keystore: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(f"keystore created: {saved_path}")
    print(f"username: {keystore.identity.username}")
    print(f"rsa_key_id: {keystore.rsa.key_id}")
    print(f"ed25519_key_id: {keystore.ed25519.key_id}")
    return EXIT_OK


def _cmd_identity(args: argparse.Namespace) -> int:
    try:
        keystore = load_keystore(args.keystore)
    except (KeystoreError, OSError) as exc:
        print(f"error: could not load keystore: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(f"username: {keystore.identity.username}")
    print(f"created_at: {keystore.identity.created_at}")
    print(f"schema_version: {keystore.schema_version}")
    print(f"rsa_key_id: {keystore.rsa.key_id}")
    print(f"ed25519_key_id: {keystore.ed25519.key_id}")
    return EXIT_OK


def _load_local_identity(path: Path, username: str) -> Keystore | None:
    try:
        keystore = load_keystore(path)
    except (KeystoreError, OSError) as exc:
        print(f"error: could not load keystore: {exc}", file=sys.stderr)
        return None
    if keystore.identity.username != username:
        print(
            f"error: keystore username is '{keystore.identity.username}', not '{username}'",
            file=sys.stderr,
        )
        return None
    return keystore


def _prompt_password(prompt: str) -> str | None:
    try:
        return getpass.getpass(prompt)
    except (EOFError, KeyboardInterrupt):
        print("error: password prompt cancelled", file=sys.stderr)
        return None


def _persist_session(session: Session) -> bool:
    path = default_session_path()
    try:
        store = SessionStore.load(path)
        store.put(session)
        store.save(path)
    except (SessionError, OSError) as exc:
        print(f"error: could not save session: {exc}", file=sys.stderr)
        return False
    return True


def _cmd_register(args: argparse.Namespace) -> int:
    keystore = _load_local_identity(args.keystore, args.username)
    if keystore is None:
        return EXIT_ERROR
    try:
        validate_register_username(args.username)
    except ClientError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    try:
        key_payload = server_key_payload(keystore)
    except KeyExchangeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    password = _prompt_password("Server password: ")
    if password is None:
        return EXIT_ERROR
    confirmation = _prompt_password("Confirm server password: ")
    if confirmation is None:
        return EXIT_ERROR
    if not password:
        print("error: server password must not be empty", file=sys.stderr)
        return EXIT_ERROR
    if password != confirmation:
        print("error: server passwords do not match", file=sys.stderr)
        return EXIT_ERROR
    try:
        client = ApiClient(args.server)
    except ClientError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    try:
        client.register(args.username, password)
    except ClientError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    try:
        session = client.login(args.username, password)
        confirmed_username = client.me(session.token)
    except ClientError as exc:
        print(f"error: account registered, but login failed: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if confirmed_username != args.username:
        print("error: server returned a different username", file=sys.stderr)
        return EXIT_ERROR
    try:
        published_username = client.publish_keys(session.token, **key_payload)
    except ClientError as exc:
        print(
            f"error: account registered, but key publication failed: {exc}",
            file=sys.stderr,
        )
        return EXIT_ERROR
    if published_username != args.username:
        print("error: server returned a different username", file=sys.stderr)
        return EXIT_ERROR
    if not _persist_session(session):
        return EXIT_ERROR
    print(f"registered: {args.username}")
    print(f"keys published: {args.username}")
    print(f"logged in: {args.username}")
    return EXIT_OK


def _cmd_login(args: argparse.Namespace) -> int:
    if _load_local_identity(args.keystore, args.username) is None:
        return EXIT_ERROR
    password = _prompt_password("Server password: ")
    if password is None:
        return EXIT_ERROR
    if not password:
        print("error: server password must not be empty", file=sys.stderr)
        return EXIT_ERROR
    try:
        client = ApiClient(args.server)
        session = client.login(args.username, password)
        confirmed_username = client.me(session.token)
    except ClientError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if confirmed_username != args.username:
        print("error: server returned a different username", file=sys.stderr)
        return EXIT_ERROR
    if not _persist_session(session):
        return EXIT_ERROR
    print(f"logged in: {args.username}")
    return EXIT_OK


def _cmd_send(args: argparse.Namespace) -> int:
    try:
        keystore = load_keystore(args.keystore)
    except (KeystoreError, OSError) as exc:
        print(f"error: could not load keystore: {exc}", file=sys.stderr)
        return EXIT_ERROR
    sender = keystore.identity.username
    try:
        session_store = SessionStore.load(default_session_path())
    except (SessionError, OSError) as exc:
        print(f"error: could not load session store: {exc}", file=sys.stderr)
        return EXIT_ERROR
    session = session_store.get_valid(args.server, sender)
    if session is None:
        print(
            f"error: not logged in as {sender}; run "
            f"'securechat login --username {sender} --server {args.server}' first",
            file=sys.stderr,
        )
        return EXIT_ERROR
    try:
        tofu = TofuStore.load(default_tofu_path())
    except (TofuError, OSError) as exc:
        print(f"error: could not load TOFU store: {exc}", file=sys.stderr)
        return EXIT_ERROR
    try:
        pinned = tofu.get(args.recipient)
    except TofuError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if pinned is None:
        print(
            f"error: contact '{args.recipient}' is not pinned; run "
            f"'securechat fingerprint {args.recipient}' first",
            file=sys.stderr,
        )
        return EXIT_ERROR
    try:
        client = ApiClient(args.server)
        peer_keys = client.lookup_keys(args.recipient)
    except ClientError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    try:
        tofu.check(peer_keys)
    except TofuError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    passphrase = _prompt_password("Keystore passphrase: ")
    if passphrase is None:
        return EXIT_ERROR
    if not passphrase:
        print("error: keystore passphrase must not be empty", file=sys.stderr)
        return EXIT_ERROR
    try:
        unlocked = unlock_keystore(keystore, passphrase)
    except (KeystoreError, OSError) as exc:
        print(f"error: could not unlock keystore: {exc}", file=sys.stderr)
        return EXIT_ERROR
    counter_path = default_counter_path()
    try:
        counters = CounterStore.load(counter_path)
        counter = counters.next(args.server, sender, args.recipient)
        counters.save(counter_path)
    except (CounterError, OSError) as exc:
        print(f"error: could not allocate message counter: {exc}", file=sys.stderr)
        return EXIT_ERROR
    try:
        envelope = build_signed_envelope(
            keystore=keystore,
            unlocked=unlocked,
            peer_keys=peer_keys,
            plaintext=args.message,
            counter=counter,
        )
    except OutboundMessageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    try:
        client.send_envelope(session.token, args.recipient, envelope)
    except ClientError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(f"message_id: {envelope.message_id}")
    print("status: delivered")
    return EXIT_OK


def _cmd_inbox(args: argparse.Namespace) -> int:
    try:
        keystore = load_keystore(args.keystore)
    except (KeystoreError, OSError) as exc:
        print(f"error: could not load keystore: {exc}", file=sys.stderr)
        return EXIT_ERROR
    username = keystore.identity.username
    try:
        session_store = SessionStore.load(default_session_path())
    except (SessionError, OSError) as exc:
        print(f"error: could not load session store: {exc}", file=sys.stderr)
        return EXIT_ERROR
    session = session_store.get_valid(args.server, username)
    if session is None:
        print(
            f"error: not logged in as {username}; run "
            f"'securechat login --username {username} --server {args.server}' first",
            file=sys.stderr,
        )
        return EXIT_ERROR
    try:
        tofu = TofuStore.load(default_tofu_path())
    except (TofuError, OSError) as exc:
        print(f"error: could not load TOFU store: {exc}", file=sys.stderr)
        return EXIT_ERROR
    try:
        replay = ReplayGuard(state_path=default_replay_path())
    except (ReplayStateError, OSError) as exc:
        print(f"error: could not load replay state: {exc}", file=sys.stderr)
        return EXIT_ERROR
    passphrase = _prompt_password("Keystore passphrase: ")
    if passphrase is None:
        return EXIT_ERROR
    if not passphrase:
        print("error: keystore passphrase must not be empty", file=sys.stderr)
        return EXIT_ERROR
    try:
        unlocked = unlock_keystore(keystore, passphrase)
    except (KeystoreError, OSError) as exc:
        print(f"error: could not unlock keystore: {exc}", file=sys.stderr)
        return EXIT_ERROR
    try:
        client = ApiClient(args.server)
    except ClientError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    processor = InboxProcessor(
        keystore=keystore,
        unlocked=unlocked,
        tofu=tofu,
        replay=replay,
        lookup_keys=client.lookup_keys,
    )
    stream = None
    try:
        stream = client.receive_envelopes(
            session.token,
            expected_username=username,
        )
        for raw_envelope in stream:
            try:
                message = processor.process(raw_envelope)
            except InboxRejection as exc:
                print(f"rejected message: {exc.reason}", file=sys.stderr)
            except InboxStateError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return EXIT_ERROR
            else:
                print(f"{message.sender}: {message.plaintext}", flush=True)
            if args.once:
                break
    except ClientError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        return EXIT_OK
    finally:
        if stream is not None:
            close = getattr(stream, "close", None)
            if close is not None:
                close()
    return EXIT_OK


def _format_fingerprint(fingerprint: str) -> str:
    return " ".join(fingerprint[index : index + 4] for index in range(0, len(fingerprint), 4))


def _load_peer_keys(path: Path) -> PeerPublicKeys:
    data = path.read_bytes()
    if len(data) > MAX_PUBLIC_KEYS_FILE_BYTES:
        raise FingerprintError("public-keys file exceeds maximum size")
    try:
        parsed = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FingerprintError("public-keys file is not valid UTF-8 JSON") from exc
    if not isinstance(parsed, dict):
        raise FingerprintError("public-keys file must contain a JSON object")
    return PeerPublicKeys.from_dict(parsed)


def _cmd_own_fingerprint(args: argparse.Namespace) -> int:
    try:
        keystore = load_keystore(args.keystore)
    except (KeystoreError, OSError) as exc:
        print(f"error: could not load keystore: {exc}", file=sys.stderr)
        return EXIT_ERROR
    try:
        passphrase = getpass.getpass("Keystore passphrase: ")
    except (EOFError, KeyboardInterrupt):
        print("error: passphrase prompt cancelled", file=sys.stderr)
        return EXIT_ERROR
    if not passphrase:
        print("error: passphrase must not be empty", file=sys.stderr)
        return EXIT_ERROR
    try:
        unlock_keystore(keystore, passphrase)
        peer_keys = PeerPublicKeys.from_keystore(keystore)
    except (KeystoreError, FingerprintError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(f"username: {keystore.identity.username}")
    print(f"fingerprint: {_format_fingerprint(peer_keys.fingerprint())}")
    return EXIT_OK


def _cmd_reset_fingerprint(username: str) -> int:
    store_path = default_tofu_path()
    try:
        store = TofuStore.load(store_path)
    except (TofuError, OSError) as exc:
        print(f"error: could not load TOFU store: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if store.get(username) is None:
        print(f"no TOFU pin for {username}")
        return EXIT_OK
    print(f"warning: resetting discards the pinned fingerprint for {username}")
    print(f"warning: the next key presented for {username} will be treated as new")
    try:
        confirmed = input(f"Type 'yes' to reset the TOFU pin for {username}: ")
    except (EOFError, KeyboardInterrupt):
        print("error: reset confirmation cancelled", file=sys.stderr)
        return EXIT_ERROR
    if confirmed.strip().lower() != "yes":
        print("error: TOFU pin not reset; confirmation declined", file=sys.stderr)
        return EXIT_ERROR
    try:
        store.reset(username)
        store.save(store_path)
    except (TofuError, OSError) as exc:
        print(f"error: could not reset TOFU pin: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(f"reset TOFU pin for {username}")
    return EXIT_OK


def _cmd_verify_contact(
    args: argparse.Namespace,
    peer_keys: PeerPublicKeys | None = None,
) -> int:
    if peer_keys is None:
        try:
            peer_keys = _load_peer_keys(args.public_keys)
        except (FingerprintError, OSError) as exc:
            print(f"error: could not load public keys: {exc}", file=sys.stderr)
            return EXIT_ERROR
    if peer_keys.username != args.username:
        print(
            f"error: public keys are for '{peer_keys.username}', not '{args.username}'",
            file=sys.stderr,
        )
        return EXIT_ERROR
    store_path = default_tofu_path()
    try:
        store = TofuStore.load(store_path)
        result = store.check(peer_keys)
    except TofuMismatchError as exc:
        print(
            "error: fingerprint changed, refusing to continue until verified",
            file=sys.stderr,
        )
        print(f"contact: {exc.username}", file=sys.stderr)
        print(
            f"pinned fingerprint: {_format_fingerprint(exc.expected_fingerprint)}", file=sys.stderr
        )
        print(
            f"presented fingerprint: {_format_fingerprint(exc.actual_fingerprint)}",
            file=sys.stderr,
        )
        print(
            f"verify out of band, then reset: securechat fingerprint {exc.username} --reset",
            file=sys.stderr,
        )
        return EXIT_ERROR
    except (TofuError, OSError) as exc:
        print(f"error: could not load TOFU store: {exc}", file=sys.stderr)
        return EXIT_ERROR
    formatted = _format_fingerprint(result.fingerprint)
    if result.first_use:
        print(f"first use for {peer_keys.username}")
        print(f"fingerprint: {formatted}")
        try:
            confirmed = input("Confirm this fingerprint out-of-band and type 'yes' to pin it: ")
        except (EOFError, KeyboardInterrupt):
            print("error: fingerprint confirmation cancelled", file=sys.stderr)
            return EXIT_ERROR
        if confirmed.strip().lower() not in ("yes", "y"):
            print("error: fingerprint not pinned; confirmation declined", file=sys.stderr)
            return EXIT_ERROR
        try:
            store.save(store_path)
        except OSError as exc:
            print(f"error: could not save TOFU pin: {exc}", file=sys.stderr)
            return EXIT_ERROR
        print(f"pinned fingerprint for {peer_keys.username}")
        return EXIT_OK
    print(f"fingerprint: {formatted}")
    print(f"ok: {peer_keys.username} matches the pinned fingerprint")
    return EXIT_OK


def _cmd_fingerprint(args: argparse.Namespace) -> int:
    if args.username is None:
        if args.public_keys is not None or args.reset:
            print(
                "error: --public-keys and --reset require a contact username",
                file=sys.stderr,
            )
            return EXIT_USAGE
        return _cmd_own_fingerprint(args)
    if args.reset:
        if args.public_keys is not None:
            print("error: --reset cannot be combined with --public-keys", file=sys.stderr)
            return EXIT_USAGE
        return _cmd_reset_fingerprint(args.username)
    if args.public_keys is not None:
        return _cmd_verify_contact(args)
    try:
        client = ApiClient(args.server)
        peer_keys = client.lookup_keys(args.username)
    except ClientError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    return _cmd_verify_contact(args, peer_keys)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help(sys.stderr)
        return EXIT_USAGE
    if args.command == "init":
        return _cmd_init(args)
    if args.command == "identity":
        return _cmd_identity(args)
    if args.command == "register":
        return _cmd_register(args)
    if args.command == "login":
        return _cmd_login(args)
    if args.command == "send":
        return _cmd_send(args)
    if args.command == "inbox":
        return _cmd_inbox(args)
    if args.command == "fingerprint":
        return _cmd_fingerprint(args)
    issue = _STUB_ISSUES[args.command]
    print(
        f"error: '{args.command}' is not implemented yet (wired in {issue})",
        file=sys.stderr,
    )
    return EXIT_NOT_IMPLEMENTED


__all__ = [
    "DEFAULT_SERVER_URL",
    "EXIT_ERROR",
    "EXIT_NOT_IMPLEMENTED",
    "EXIT_OK",
    "EXIT_USAGE",
    "build_parser",
    "main",
    "parse_args",
]

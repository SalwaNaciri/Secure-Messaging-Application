"""Recipient-side verification, decryption, and replay-protected inbox processing."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass

from securechat.client import ClientError
from securechat.crypto.hybrid import HybridDecryptionError, decrypt_message
from securechat.crypto.signing import verify_envelope
from securechat.fingerprints import PeerPublicKeys
from securechat.key_exchange import KeyExchangeError, load_peer_key_objects
from securechat.keystore import Keystore, UnlockedKeyMaterial
from securechat.protocol.envelope import EnvelopeValidationError, MessageEnvelope
from securechat.replay import ReplayError, ReplayGuard
from securechat.tofu import TofuError, TofuStore

REJECT_BAD_SIGNATURE = "bad-signature"
REJECT_REPLAY = "replay"
REJECT_STALE = "stale"
REJECT_UNKNOWN_KEY = "unknown-key"
REJECT_WRONG_RECIPIENT = "wrong-recipient"

SAFE_REJECTION_REASONS = frozenset(
    {
        REJECT_BAD_SIGNATURE,
        REJECT_REPLAY,
        REJECT_STALE,
        REJECT_UNKNOWN_KEY,
        REJECT_WRONG_RECIPIENT,
    }
)


class InboxStateError(RuntimeError):
    """The local replay state could not be persisted; no message is displayed."""


class InboxRejection(Exception):
    """A message failed verification and is represented only by a safe reason code."""

    def __init__(self, reason: str) -> None:
        if reason not in SAFE_REJECTION_REASONS:
            raise ValueError(f"unsupported rejection reason: {reason!r}")
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class IncomingMessage:
    """A verified, decrypted message ready for local display."""

    sender: str
    message_id: str
    counter: int
    timestamp: int
    plaintext: str


class InboxProcessor:
    """Apply the receive pipeline to each envelope from the live relay."""

    def __init__(
        self,
        *,
        keystore: Keystore,
        unlocked: UnlockedKeyMaterial,
        tofu: TofuStore,
        replay: ReplayGuard,
        lookup_keys: Callable[[str], PeerPublicKeys],
    ) -> None:
        self._keystore = keystore
        self._unlocked = unlocked
        self._tofu = tofu
        self._replay = replay
        self._lookup_keys = lookup_keys
        self._peer_cache: dict[str, PeerPublicKeys] = {}

    def process(self, raw_envelope: object) -> IncomingMessage:
        """Verify, decrypt, and record one envelope, or reject it safely."""
        if not isinstance(raw_envelope, Mapping):
            raise InboxRejection(REJECT_BAD_SIGNATURE)
        try:
            envelope = MessageEnvelope.from_dict(raw_envelope)
        except EnvelopeValidationError:
            raise InboxRejection(REJECT_BAD_SIGNATURE) from None

        if envelope.recipient_id != self._keystore.identity.username:
            raise InboxRejection(REJECT_WRONG_RECIPIENT)
        if envelope.recipient_key_id != self._keystore.rsa.key_id:
            raise InboxRejection(REJECT_WRONG_RECIPIENT)

        try:
            pin = self._tofu.get(envelope.sender_id)
        except TofuError:
            raise InboxRejection(REJECT_UNKNOWN_KEY) from None
        if pin is None:
            raise InboxRejection(REJECT_UNKNOWN_KEY)
        if envelope.sender_key_id != pin.ed25519_key_id:
            raise InboxRejection(REJECT_BAD_SIGNATURE)

        peer = self._peer_cache.get(envelope.sender_id)
        if peer is None:
            try:
                peer = self._lookup_keys(envelope.sender_id)
                self._tofu.check(peer)
            except (ClientError, KeyExchangeError, TofuError):
                raise InboxRejection(REJECT_UNKNOWN_KEY) from None
            if (
                not isinstance(peer, PeerPublicKeys)
                or peer.username != envelope.sender_id
                or peer.ed25519_key_id != pin.ed25519_key_id
            ):
                raise InboxRejection(REJECT_UNKNOWN_KEY)
            self._peer_cache[envelope.sender_id] = peer

        try:
            _, sender_signing_key = load_peer_key_objects(peer)
        except KeyExchangeError:
            raise InboxRejection(REJECT_UNKNOWN_KEY) from None
        if not verify_envelope(envelope, sender_signing_key):
            raise InboxRejection(REJECT_BAD_SIGNATURE)

        try:
            plaintext_bytes = decrypt_message(
                envelope,
                sender_id=envelope.sender_id,
                recipient_id=envelope.recipient_id,
                message_id=envelope.message_id,
                counter=envelope.counter,
                timestamp=envelope.timestamp,
                recipient_private_key=self._unlocked.rsa_private_key,
            )
        except HybridDecryptionError:
            raise InboxRejection(REJECT_BAD_SIGNATURE) from None
        try:
            plaintext = plaintext_bytes.decode("utf-8")
        except UnicodeDecodeError:
            raise InboxRejection(REJECT_BAD_SIGNATURE) from None

        try:
            self._replay.accept(envelope)
        except ReplayError as exc:
            if exc.reason in ("timestamp_too_old", "timestamp_in_future"):
                raise InboxRejection(REJECT_STALE) from None
            raise InboxRejection(REJECT_REPLAY) from None
        except OSError as exc:
            raise InboxStateError(f"could not save replay state: {exc}") from None

        return IncomingMessage(
            sender=envelope.sender_id,
            message_id=envelope.message_id,
            counter=envelope.counter,
            timestamp=envelope.timestamp,
            plaintext=plaintext,
        )


__all__ = [
    "REJECT_BAD_SIGNATURE",
    "REJECT_REPLAY",
    "REJECT_STALE",
    "REJECT_UNKNOWN_KEY",
    "REJECT_WRONG_RECIPIENT",
    "SAFE_REJECTION_REASONS",
    "InboxProcessor",
    "InboxRejection",
    "InboxStateError",
    "IncomingMessage",
]

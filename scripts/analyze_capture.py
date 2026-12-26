"""Analyze a lab pcap for traffic counts, TLS state, visible metadata/secrets and canary leaks.

The lab runs with TLS off. The message payload is expected to be ciphertext and
the canary must not be visible, but endpoints, usernames, HTTP request lines,
WebSocket upgrades and the synthetic lab password and session tokens are
visible in clear on the wire. This script reports all of that honestly instead
of hiding the synthetic credentials, and fails on empty captures, captures
without the full server/client flow, clear-text canary leaks, or missing
positive control evidence.
"""

from __future__ import annotations

import argparse
import json
import re
import socket
import struct
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

SERVER_PORT = 8443
CANARY = "CANARY-LAB-7c2e"
PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": "<",
    b"\xa1\xb2\xc3\xd4": ">",
    b"\x4d\x3c\xb2\xa1": "<",
    b"\xa1\xb2\x3c\x4d": ">",
}
USERNAME_RE = re.compile(rb'"(?:username|sender_id|recipient_id)"\s*:\s*"([A-Za-z0-9_.-]{1,64})"')
KEY_PATH_RE = re.compile(rb"/keys/([A-Za-z0-9_.-]{1,64})")
CIPHERTEXT_RE = re.compile(rb'"ciphertext"\s*:\s*"[A-Za-z0-9_-]+={0,2}"')
PASSWORD_RE = re.compile(rb'"password"\s*:\s*"([^"]*)"')
TOKEN_RE = re.compile(rb'"token"\s*:\s*"([^"]*)"')
BEARER_RE = re.compile(rb"Authorization\s*:\s*Bearer\s+([A-Za-z0-9._~+/=-]+)", re.IGNORECASE)
HTTP_REQUEST_RE = re.compile(rb"(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(/\S*)\s+HTTP/1\.[01]")
WS_UPGRADE_RE = re.compile(rb"upgrade\s*:\s*websocket", re.IGNORECASE)
TLS_NOTE = (
    "TLS is off: the application-layer payload is ciphertext and the canary is not visible, "
    "but metadata (usernames, endpoints) is visible, as are HTTP request lines and WebSocket "
    "upgrades; the synthetic password and session tokens are visible in clear (see "
    "visible_secrets). TLS is required to protect credentials, tokens and metadata "
    "(issues #36, #12, #72)."
)
VISIBLE_SECRETS_NOTE = (
    "Synthetic lab password and session tokens are visible in clear because TLS is off. "
    "This is expected for the synthetic lab and reported explicitly rather than hidden; "
    "TLS is required to protect them on real networks (issues #36, #12, #72)."
)
SUMMARY = (
    "TLS is off: the message payload is ciphertext and the canary is not visible, but the "
    "synthetic password, session tokens and metadata are visible in clear. This is expected "
    "for the synthetic lab and is why TLS is required (issues #36, #12, #72)."
)


class CaptureError(ValueError):
    """Raised when a pcap cannot be parsed."""


@dataclass(frozen=True, slots=True)
class Packet:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    payload: bytes


def _parse_ipv4(data: bytes) -> Packet | None:
    if len(data) < 20:
        return None
    version_ihl = data[0]
    if version_ihl >> 4 != 4:
        return None
    ihl = (version_ihl & 0x0F) * 4
    if ihl < 20 or len(data) < ihl:
        return None
    total_len = struct.unpack("!H", data[2:4])[0]
    if total_len < ihl:
        return None
    end = min(len(data), total_len)
    if data[9] != 6:
        return None
    src_ip = socket.inet_ntoa(data[12:16])
    dst_ip = socket.inet_ntoa(data[16:20])
    tcp = data[ihl:end]
    if len(tcp) < 20:
        return None
    src_port, dst_port = struct.unpack("!HH", tcp[0:4])
    data_offset = (tcp[12] >> 4) * 4
    if data_offset < 20 or len(tcp) < data_offset:
        return None
    return Packet(
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        payload=tcp[data_offset:],
    )


def _parse_frame(linktype: int, frame: bytes) -> Packet | None:
    if linktype == 1:
        if len(frame) < 14:
            return None
        ethertype = struct.unpack("!H", frame[12:14])[0]
        offset = 14
        while ethertype == 0x8100 and len(frame) >= offset + 4:
            ethertype = struct.unpack("!H", frame[offset + 2 : offset + 4])[0]
            offset += 4
        if ethertype != 0x0800:
            return None
        return _parse_ipv4(frame[offset:])
    if linktype == 113:
        if len(frame) < 16:
            return None
        protocol = struct.unpack("!H", frame[14:16])[0]
        if protocol != 0x0800:
            return None
        return _parse_ipv4(frame[16:])
    if linktype == 276:
        if len(frame) < 20:
            return None
        protocol = struct.unpack("!H", frame[0:2])[0]
        if protocol != 0x0800:
            return None
        return _parse_ipv4(frame[20:])
    if linktype in (101, 12):
        return _parse_ipv4(frame)
    return None


def parse_pcap(data: bytes) -> list[Packet | None]:
    if len(data) < 24:
        raise CaptureError("pcap is shorter than the global header")
    magic = data[:4]
    endian = PCAP_MAGICS.get(magic)
    if endian is None:
        raise CaptureError("unsupported pcap magic")
    _, major, minor, _, _, _, linktype = struct.unpack(endian + "IHHiIII", data[:24])
    if major != 2 or minor != 4:
        raise CaptureError(f"unsupported pcap version {major}.{minor}")
    packets: list[Packet | None] = []
    offset = 24
    while offset < len(data):
        if offset + 16 > len(data):
            raise CaptureError("truncated packet header")
        _, _, incl_len, _ = struct.unpack(endian + "IIII", data[offset : offset + 16])
        offset += 16
        if incl_len > len(data) - offset:
            raise CaptureError("truncated packet data")
        frame = data[offset : offset + incl_len]
        offset += incl_len
        packets.append(_parse_frame(linktype, frame))
    return packets


def _detect_tls(payloads: list[bytes]) -> str:
    for payload in payloads:
        if len(payload) >= 3 and payload[0] in (0x14, 0x15, 0x16, 0x17) and payload[1] == 0x03:
            return "on"
    return "off"


def _extract_usernames(payloads: list[bytes]) -> list[str]:
    usernames: set[str] = set()
    for payload in payloads:
        for match in USERNAME_RE.finditer(payload):
            usernames.add(match.group(1).decode("ascii"))
        for match in KEY_PATH_RE.finditer(payload):
            usernames.add(match.group(1).decode("ascii"))
    return sorted(usernames)


def _extract_endpoints(packets: list[Packet]) -> list[str]:
    endpoints: set[str] = set()
    for packet in packets:
        endpoints.add(f"{packet.src_ip}:{packet.src_port}")
        endpoints.add(f"{packet.dst_ip}:{packet.dst_port}")
    return sorted(endpoints)


def _extract_http_metadata(payloads: list[bytes]) -> tuple[list[str], int]:
    requests: list[str] = []
    upgrades = 0
    for payload in payloads:
        matches = list(HTTP_REQUEST_RE.finditer(payload))
        for match in matches:
            method = match.group(1).decode("ascii")
            path = match.group(2).decode("ascii", errors="replace")
            requests.append(f"{method} {path}")
        if matches and WS_UPGRADE_RE.search(payload):
            upgrades += 1
    return requests, upgrades


def _iter_websocket_messages(payload: bytes) -> Iterator[bytes]:
    offset = 0
    while offset + 2 <= len(payload):
        first, second = payload[offset], payload[offset + 1]
        if not first & 0x80:
            return
        opcode = first & 0x0F
        if opcode not in (0, 1, 2, 8, 9, 10):
            return
        masked = bool(second & 0x80)
        length = second & 0x7F
        position = offset + 2
        if length == 126:
            if position + 2 > len(payload):
                return
            length = int.from_bytes(payload[position : position + 2], "big")
            position += 2
        elif length == 127:
            if position + 8 > len(payload):
                return
            length = int.from_bytes(payload[position : position + 8], "big")
            position += 8
        mask = b""
        if masked:
            if position + 4 > len(payload):
                return
            mask = payload[position : position + 4]
            position += 4
        if position + length > len(payload):
            return
        data = payload[position : position + length]
        if masked:
            data = bytes(byte ^ mask[index % 4] for index, byte in enumerate(data))
        if opcode in (0, 1, 2):
            yield data
        offset = position + length


def _extract_visible_secrets(payloads: list[bytes]) -> dict[str, object]:
    websocket_messages = [
        message for payload in payloads for message in _iter_websocket_messages(payload)
    ]
    scan_payloads = [*payloads, *websocket_messages]
    password_occurrences = 0
    token_occurrences = 0
    password_values: list[str] = []
    token_values: list[str] = []
    bearer_headers = 0
    websocket_auth_frames = 0
    for payload in scan_payloads:
        for match in PASSWORD_RE.finditer(payload):
            password_occurrences += 1
            value = match.group(1).decode("utf-8", errors="replace")
            if value not in password_values:
                password_values.append(value)
        for match in TOKEN_RE.finditer(payload):
            token_occurrences += 1
            value = match.group(1).decode("utf-8", errors="replace")
            if value not in token_values:
                token_values.append(value)
        bearer_headers += len(BEARER_RE.findall(payload))
        if (b'"type":"auth"' in payload or b'"type": "auth"' in payload) and TOKEN_RE.search(
            payload
        ):
            websocket_auth_frames += 1
    return {
        "classification": "synthetic",
        "password_fields": {
            "occurrences": password_occurrences,
            "unique_values": password_values,
        },
        "session_tokens": {
            "occurrences": token_occurrences,
            "unique_values": token_values,
        },
        "bearer_headers": bearer_headers,
        "websocket_auth_frames": websocket_auth_frames,
        "note": VISIBLE_SECRETS_NOTE,
    }


def _base_report() -> dict[str, object]:
    return {
        "packets_total": 0,
        "packets_server_client": 0,
        "canary_found": False,
        "tls": "off",
        "summary": SUMMARY,
        "visible_metadata": {
            "endpoints": [],
            "usernames": [],
            "http_requests": [],
            "websocket_upgrades": 0,
            "note": TLS_NOTE,
        },
        "visible_secrets": {
            "classification": "synthetic",
            "password_fields": {"occurrences": 0, "unique_values": []},
            "session_tokens": {"occurrences": 0, "unique_values": []},
            "bearer_headers": 0,
            "websocket_auth_frames": 0,
            "note": VISIBLE_SECRETS_NOTE,
        },
        "positive_control": {
            "usernames_present": False,
            "ciphertext_field_present": False,
            "http_register_present": False,
            "http_login_present": False,
            "websocket_upgrade_present": False,
            "password_visible": False,
            "session_token_visible": False,
        },
        "failures": [],
        "result": "FAIL",
    }


def analyze_capture(
    data: bytes,
    canary: str = CANARY,
    *,
    server_port: int = SERVER_PORT,
) -> dict[str, object]:
    report = _base_report()
    failures: list[str] = report["failures"]  # type: ignore[assignment]
    if not canary:
        failures.append("canary must not be empty")
        return report
    try:
        packets = parse_pcap(data)
    except CaptureError as exc:
        failures.append(f"invalid pcap: {exc}")
        return report

    report["packets_total"] = len(packets)
    server_client = [
        packet
        for packet in packets
        if packet is not None and (packet.src_port == server_port or packet.dst_port == server_port)
    ]
    report["packets_server_client"] = len(server_client)
    payloads = [packet.payload for packet in packets if packet is not None and packet.payload]
    canary_bytes = canary.encode("utf-8")
    canary_found = any(canary_bytes in payload for payload in payloads)
    report["canary_found"] = canary_found
    report["tls"] = _detect_tls(payloads)

    usernames = _extract_usernames(payloads)
    http_requests, websocket_upgrades = _extract_http_metadata(payloads)
    report["visible_metadata"] = {
        "endpoints": _extract_endpoints(server_client),
        "usernames": usernames,
        "http_requests": http_requests,
        "websocket_upgrades": websocket_upgrades,
        "note": TLS_NOTE,
    }
    visible_secrets = _extract_visible_secrets(payloads)
    report["visible_secrets"] = visible_secrets
    password_fields = visible_secrets["password_fields"]
    session_tokens = visible_secrets["session_tokens"]
    password_visible = isinstance(password_fields, dict) and bool(
        password_fields.get("unique_values")
    )
    session_token_visible = isinstance(session_tokens, dict) and bool(
        session_tokens.get("unique_values")
    )
    usernames_present = {"alice", "bob"}.issubset(set(usernames))
    ciphertext_field_present = any(CIPHERTEXT_RE.search(payload) for payload in payloads)
    http_register_present = "POST /register" in http_requests
    http_login_present = "POST /login" in http_requests
    websocket_upgrade_present = websocket_upgrades > 0
    report["positive_control"] = {
        "usernames_present": usernames_present,
        "ciphertext_field_present": ciphertext_field_present,
        "http_register_present": http_register_present,
        "http_login_present": http_login_present,
        "websocket_upgrade_present": websocket_upgrade_present,
        "password_visible": password_visible,
        "session_token_visible": session_token_visible,
    }

    if len(packets) == 0:
        failures.append("empty capture: 0 packets")
    elif len(server_client) == 0:
        failures.append("no server-client packets")
    else:
        if not usernames_present:
            failures.append("positive control missing: usernames alice and bob")
        if not ciphertext_field_present:
            failures.append("positive control missing: ciphertext field")
        if not http_register_present:
            failures.append("positive control missing: POST /register")
        if not http_login_present:
            failures.append("positive control missing: POST /login")
        if not websocket_upgrade_present:
            failures.append("positive control missing: WebSocket upgrade")
        if not password_visible:
            failures.append("positive control missing: visible password field")
        if not session_token_visible:
            failures.append("positive control missing: visible session token")
    if canary_found:
        failures.append("canary found in clear text")
    report["result"] = "PASS" if not failures else "FAIL"
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pcap", type=Path, required=True)
    parser.add_argument("--canary", default=CANARY)
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args(argv)
    if not args.canary:
        parser.error("--canary must not be empty")
    try:
        data = args.pcap.read_bytes()
    except OSError as exc:
        report = _base_report()
        failures: list[str] = report["failures"]  # type: ignore[assignment]
        failures.append(f"could not read pcap: {type(exc).__name__}: {exc}")
    else:
        report = analyze_capture(data, args.canary)
    report["pcap"] = str(args.pcap)
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    print(text, end="")
    return 0 if report["result"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())

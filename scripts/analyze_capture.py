"""Analyze a lab pcap for traffic counts, TLS state, metadata and canary leaks.

The lab runs with TLS off. The application-layer payload is expected to be
ciphertext, but metadata such as endpoints and usernames is visible on the
wire. This script reports that honestly and fails on empty captures, captures
without server/client traffic, clear-text canary leaks, or missing positive
control evidence.
"""

from __future__ import annotations

import argparse
import json
import re
import socket
import struct
import sys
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
TLS_NOTE = (
    "TLS is off: the application-layer payload is ciphertext, but metadata "
    "(usernames, endpoints) is visible."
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


def _base_report() -> dict[str, object]:
    return {
        "packets_total": 0,
        "packets_server_client": 0,
        "canary_found": False,
        "tls": "off",
        "visible_metadata": {
            "endpoints": [],
            "usernames": [],
            "note": TLS_NOTE,
        },
        "positive_control": {
            "usernames_present": False,
            "ciphertext_field_present": False,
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
    report["visible_metadata"] = {
        "endpoints": _extract_endpoints(server_client),
        "usernames": usernames,
        "note": TLS_NOTE,
    }
    usernames_present = {"alice", "bob"}.issubset(set(usernames))
    ciphertext_field_present = any(CIPHERTEXT_RE.search(payload) for payload in payloads)
    report["positive_control"] = {
        "usernames_present": usernames_present,
        "ciphertext_field_present": ciphertext_field_present,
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

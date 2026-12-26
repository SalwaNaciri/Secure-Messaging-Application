"""Tests for the lab capture analyzer and its synthetic positive control."""

from __future__ import annotations

import importlib.util
import json
import struct
import sys
from pathlib import Path
from types import ModuleType

import pytest

from securechat.fingerprints import PeerPublicKeys
from securechat.keystore import generate_keystore, unlock_keystore
from securechat.sending import build_signed_envelope

ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "analyze_capture.py"
CANARY = "CANARY-LAB-7c2e"
PASSPHRASE = "synthetic keystore passphrase"


def _load_analyzer() -> ModuleType:
    spec = importlib.util.spec_from_file_location("securechat_analyze_capture", SCRIPT_PATH)
    if spec is None or spec.loader is None:
        raise AssertionError("could not load analyzer script")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


analyzer = _load_analyzer()


def _tcp_packet(payload: bytes, *, src_port: int = 8443, dst_port: int = 50000) -> bytes:
    eth = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00"
    total_len = 20 + 20 + len(payload)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        0,
        0,
        64,
        6,
        0,
        bytes([10, 0, 0, 1]),
        bytes([10, 0, 0, 2]),
    )
    tcp = struct.pack("!HHIIBBHHH", src_port, dst_port, 0, 0, 0x50, 0x18, 65535, 0, 0)
    return eth + ip + tcp + payload


def _build_pcap(frames: list[bytes], *, linktype: int = 1) -> bytes:
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
    records = b"".join(
        struct.pack("<IIII", 0, 0, len(frame), len(frame)) + frame for frame in frames
    )
    return header + records


def _real_envelope_payload() -> bytes:
    alice = generate_keystore(
        "alice",
        PASSPHRASE,
        time_cost=1,
        memory_cost_kib=8192,
        parallelism=1,
        created_at=1,
    )
    bob = generate_keystore(
        "bob",
        PASSPHRASE,
        time_cost=1,
        memory_cost_kib=8192,
        parallelism=1,
        created_at=1,
    )
    envelope = build_signed_envelope(
        keystore=alice,
        unlocked=unlock_keystore(alice, PASSPHRASE),
        peer_keys=PeerPublicKeys.from_keystore(bob),
        plaintext=f"{CANARY} synthetic lab message",
        counter=0,
    )
    return envelope.to_json().encode("utf-8")


def _full_flow_frames(envelope_payload: bytes) -> list[bytes]:
    request = {"src_port": 50000, "dst_port": 8443}
    response = {"src_port": 8443, "dst_port": 50000}
    password = b"synthetic-server-password-123"
    token = b"synthetic-token-alice"
    return [
        _tcp_packet(
            b"POST /register HTTP/1.1\r\nHost: server:8443\r\n"
            b"Content-Type: application/json\r\n\r\n"
            b'{"username":"alice","password":"' + password + b'"}',
            **request,
        ),
        _tcp_packet(
            b"POST /login HTTP/1.1\r\nHost: server:8443\r\n"
            b"Content-Type: application/json\r\n\r\n"
            b'{"username":"alice","password":"' + password + b'"}',
            **request,
        ),
        _tcp_packet(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
            b'{"token":"' + token + b'","token_type":"bearer","expires_at":1}',
            **response,
        ),
        _tcp_packet(
            b"GET /me HTTP/1.1\r\nHost: server:8443\r\n"
            b"Authorization: Bearer " + token + b"\r\n\r\n",
            **request,
        ),
        _tcp_packet(
            b"GET /ws HTTP/1.1\r\nHost: server:8443\r\n"
            b"Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            **request,
        ),
        _tcp_packet(
            b'{"type":"auth","token":"' + token + b'"}',
            **request,
        ),
        _tcp_packet(envelope_payload, **response),
    ]


def _full_flow_pcap() -> bytes:
    return _build_pcap(_full_flow_frames(_real_envelope_payload()))


def test_positive_control_finds_plaintext_canary() -> None:
    payload = (
        b'{"username":"alice","recipient_id":"bob","ciphertext":"YWJj","message":"CANARY-LAB-7c2e"}'
    )
    report = analyzer.analyze_capture(_build_pcap([_tcp_packet(payload)]), CANARY)

    assert report["packets_total"] == 1
    assert report["packets_server_client"] == 1
    assert report["canary_found"] is True
    assert report["tls"] == "off"
    assert report["result"] == "FAIL"
    assert "canary found in clear text" in report["failures"]
    assert report["visible_metadata"]["usernames"] == ["alice", "bob"]
    assert report["positive_control"]["usernames_present"] is True
    assert report["positive_control"]["ciphertext_field_present"] is True


def test_empty_capture_fails_without_claiming_no_plaintext() -> None:
    report = analyzer.analyze_capture(_build_pcap([]), CANARY)

    assert report["packets_total"] == 0
    assert report["packets_server_client"] == 0
    assert report["result"] == "FAIL"
    assert "empty capture: 0 packets" in report["failures"]
    assert "no plaintext found" not in json.dumps(report).lower()


def test_empty_bytes_capture_fails() -> None:
    report = analyzer.analyze_capture(b"", CANARY)

    assert report["packets_total"] == 0
    assert report["result"] == "FAIL"
    assert "invalid pcap" in report["failures"][0]


def test_capture_without_server_client_packets_fails() -> None:
    payload = b'{"username":"alice","recipient_id":"bob","ciphertext":"YWJj"}'
    report = analyzer.analyze_capture(
        _build_pcap([_tcp_packet(payload, src_port=9999, dst_port=9998)]),
        CANARY,
    )

    assert report["packets_total"] == 1
    assert report["packets_server_client"] == 0
    assert report["result"] == "FAIL"
    assert "no server-client packets" in report["failures"]


def test_real_envelope_capture_has_no_canary_and_reports_tls_off() -> None:
    report = analyzer.analyze_capture(_full_flow_pcap(), CANARY)

    assert report["packets_total"] == 7
    assert report["packets_server_client"] == 7
    assert report["canary_found"] is False
    assert report["tls"] == "off"
    assert report["result"] == "PASS"
    assert report["failures"] == []
    assert report["visible_metadata"]["usernames"] == ["alice", "bob"]
    assert report["visible_metadata"]["endpoints"] == [
        "10.0.0.1:50000",
        "10.0.0.1:8443",
        "10.0.0.2:50000",
        "10.0.0.2:8443",
    ]
    assert report["visible_metadata"]["http_requests"] == [
        "POST /register",
        "POST /login",
        "GET /me",
        "GET /ws",
    ]
    assert report["visible_metadata"]["websocket_upgrades"] == 1
    assert "application-layer payload is ciphertext" in report["visible_metadata"]["note"]
    assert "metadata (usernames, endpoints) is visible" in report["visible_metadata"]["note"]
    assert "issues #36, #12, #72" in report["visible_metadata"]["note"]
    assert report["positive_control"]["usernames_present"] is True
    assert report["positive_control"]["ciphertext_field_present"] is True
    assert report["positive_control"]["http_register_present"] is True
    assert report["positive_control"]["http_login_present"] is True
    assert report["positive_control"]["websocket_upgrade_present"] is True
    assert report["positive_control"]["password_visible"] is True
    assert report["positive_control"]["session_token_visible"] is True


def test_visible_synthetic_secrets_are_reported_not_hidden() -> None:
    report = analyzer.analyze_capture(_full_flow_pcap(), CANARY)

    secrets = report["visible_secrets"]
    assert secrets["classification"] == "synthetic"
    assert secrets["password_fields"]["occurrences"] == 2
    assert secrets["password_fields"]["unique_values"] == ["synthetic-server-password-123"]
    assert secrets["session_tokens"]["unique_values"] == ["synthetic-token-alice"]
    assert secrets["bearer_headers"] == 1
    assert secrets["websocket_auth_frames"] == 1
    assert "issues #36, #12, #72" in secrets["note"]
    assert "password" in report["summary"].lower()
    assert "session tokens" in report["summary"].lower()
    assert "canary is not visible" in report["summary"].lower()


def test_capture_missing_http_flow_or_credentials_fails() -> None:
    envelope = _real_envelope_payload()
    report = analyzer.analyze_capture(
        _build_pcap([_tcp_packet(envelope, dst_port=50000)]),
        CANARY,
    )

    assert report["result"] == "FAIL"
    assert "positive control missing: POST /register" in report["failures"]
    assert "positive control missing: POST /login" in report["failures"]
    assert "positive control missing: WebSocket upgrade" in report["failures"]
    assert "positive control missing: visible password field" in report["failures"]
    assert "positive control missing: visible session token" in report["failures"]


def test_cli_exit_codes_and_json_output(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    positive = tmp_path / "positive.pcap"
    positive.write_bytes(
        _build_pcap(
            [
                _tcp_packet(
                    b'{"username":"alice","recipient_id":"bob",'
                    b'"ciphertext":"YWJj","message":"CANARY-LAB-7c2e"}'
                )
            ]
        )
    )
    assert analyzer.main(["--pcap", str(positive), "--canary", CANARY]) == 1
    positive_report = json.loads(capsys.readouterr().out)
    assert positive_report["canary_found"] is True

    real = tmp_path / "real.pcap"
    real.write_bytes(_full_flow_pcap())
    assert analyzer.main(["--pcap", str(real), "--canary", CANARY]) == 0
    real_report = json.loads(capsys.readouterr().out)
    assert real_report["canary_found"] is False
    assert real_report["tls"] == "off"
    assert real_report["visible_secrets"]["classification"] == "synthetic"

    empty = tmp_path / "empty.pcap"
    empty.write_bytes(_build_pcap([]))
    assert analyzer.main(["--pcap", str(empty), "--canary", CANARY]) == 1
    empty_report = json.loads(capsys.readouterr().out)
    assert empty_report["packets_total"] == 0
    assert "no plaintext found" not in json.dumps(empty_report).lower()

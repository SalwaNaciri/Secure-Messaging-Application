"""Tests that execute the synthetic M4 attack scenarios through the runner script."""

from __future__ import annotations

import importlib.util
import sys
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "run_attacks.py"


def _load_attack_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("securechat_run_attacks", SCRIPT_PATH)
    if spec is None or spec.loader is None:
        raise AssertionError("could not load attack script")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


run_attacks = _load_attack_script()


@pytest.fixture(scope="module")
def harness(tmp_path_factory: pytest.TempPathFactory) -> Iterator[object]:
    with run_attacks.AttackHarness(tmp_path_factory.mktemp("attack-harness")) as active:
        yield active


def _read_log(directory: Path, name: str) -> str:
    return (directory / name).read_text(encoding="utf-8")


def test_tampering_scenario_passes(harness: object, tmp_path: Path) -> None:
    assert run_attacks.run_tampering_attack(harness, tmp_path) is True
    log = _read_log(tmp_path, "a-tampering.log")
    assert "result: PASS" in log
    assert (
        "observed_rejection_codes: bad-signature, bad-signature, bad-signature, bad-signature"
        in log
    )
    assert log.count("state_unchanged=yes") == 4
    assert "legitimate-follow-up: accepted last_counter=1" in log
    assert run_attacks.TAMPER_PLAINTEXT not in log
    assert run_attacks.KEYSTORE_PASSPHRASE not in log


def test_key_substitution_scenario_passes(harness: object, tmp_path: Path) -> None:
    assert run_attacks.run_key_substitution_attack(harness, tmp_path) is True
    log = _read_log(tmp_path, "b-key-substitution.log")
    assert "result: PASS" in log
    assert log.count("observed=tofu-mismatch before_encrypting=yes") == 2
    assert log.count("exit_code=1") == 2
    assert "passphrase_prompts=0 encrypt_calls=0 server_frames=0 counter_changed=no" in log
    assert "server for bob public keys restored after attack" in log
    assert run_attacks.KEY_SUBSTITUTION_MESSAGE not in log
    assert run_attacks.SERVER_PASSWORD not in log


def test_replay_scenario_passes(harness: object, tmp_path: Path) -> None:
    assert run_attacks.run_replay_attack(harness, tmp_path) is True
    log = _read_log(tmp_path, "c-replay.log")
    assert "result: PASS" in log
    assert "observed_rejection_codes: replay, replay, stale, replay" in log
    assert "reason=replayed_message (duplicate_message_id)" in log
    assert "reason=replayed_message (counter_not_increasing)" in log
    assert "reason=replayed_message (timestamp_too_old)" in log
    assert log.count("state_unchanged=yes") == 4
    assert "counter-gap: accepted last_counter=2" in log
    assert "inbox-restart-redelivery: observed=replay" in log
    assert run_attacks.REPLAY_GAP not in log


def test_server_visibility_scenario_passes(harness: object, tmp_path: Path) -> None:
    assert run_attacks.run_server_visibility_attack(harness, tmp_path) is True
    log = _read_log(tmp_path, "d-server-visibility.log")
    assert "result: PASS" in log
    assert "recipient-decrypted-message: yes" in log
    assert "server-activity-observed: yes" in log
    assert "db-canary-present: no" in log
    assert "db-plaintext-present: no" in log
    assert "logs-canary-present: no" in log
    assert "logs-plaintext-present: no" in log
    assert "raw-frames-canary-present: no" in log
    assert "raw-frames-plaintext-present: no" in log
    assert log.count("scanned:") >= 3
    assert run_attacks.CANARY not in log
    assert run_attacks.VISIBILITY_PLAINTEXT not in log

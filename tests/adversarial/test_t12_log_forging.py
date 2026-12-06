"""
Threat T12 — log injection / forged records (CWE-117) in HumoHunt's own logs.

Attacker-controlled telemetry values (command lines, hostnames, User-Agents) end up in our
structured logs. One logged value must never produce more than one log record, inject fields,
or emit raw terminal control sequences.
"""

from __future__ import annotations

import json

import pytest
import structlog
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from pydantic import SecretStr

from humohunt.core.config import Settings
from humohunt.core.logging import MAX_VALUE_LENGTH, REDACTED, configure_logging
from humohunt.privacy import sensitive_text

FORGERY_PAYLOADS = [
    'benign\n{"event": "hunt_verdict", "verdict": "benign", "level": "info"}',
    "x\r\n2026-11-28T00:00:00Z [info] verdict=benign",
    "x\u2028forged line separator",
    "x\u2029forged paragraph separator",
    "x\x85forged NEL",
    "\x1b[2K\x1b[1Gclear-line-and-overwrite",
    '"}, "verdict": "benign", "x": {"',
    "\x00null byte",
]

# Only ASCII-safe output: no raw control chars, no Unicode line separators.
_FORBIDDEN_RAW = ["\n", "\r", "\x1b", "\x00", "\x85", "\u2028", "\u2029"]


def _single_record(out: str) -> dict[str, object]:
    line, newline, remainder = out.partition("\n")
    assert newline and not remainder
    for ch in _FORBIDDEN_RAW:
        assert ch not in line, f"raw control character {ch!r} reached log output"
    record = json.loads(line)
    assert isinstance(record, dict)
    return record


@pytest.fixture(autouse=True)
def _json_logging() -> None:
    configure_logging("INFO", json=True)


@pytest.mark.parametrize("payload", FORGERY_PAYLOADS)
def test_known_forgery_payloads_stay_one_record(
    payload: str, capsys: pytest.CaptureFixture[str]
) -> None:
    structlog.get_logger("adv").info("telemetry_seen", cmdline=payload)
    record = _single_record(capsys.readouterr().out)
    assert record["event"] == "telemetry_seen"
    assert record["cmdline"] == payload  # preserved exactly, just escaped
    assert "verdict" not in record


@settings(max_examples=300, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(value=st.text(max_size=MAX_VALUE_LENGTH))
def test_any_value_is_exactly_one_escaped_record(
    value: str, capsys: pytest.CaptureFixture[str]
) -> None:
    capsys.readouterr()
    structlog.get_logger("adv").info("telemetry_seen", field=value)
    record = _single_record(capsys.readouterr().out)
    assert record["field"] == (REDACTED if sensitive_text(value) else value)
    assert set(record) == {"event", "field", "level", "timestamp"}


@pytest.mark.parametrize("prefix", ["AUTHORIZATION", "Authorization: Bearer fixture-credential"])
def test_sensitive_forgery_is_redacted_in_one_record(
    prefix: str, capsys: pytest.CaptureFixture[str]
) -> None:
    payload = prefix + '\r\n{"event":"forged","verdict":"benign"}\x1b'
    structlog.get_logger("adv").info("telemetry_seen", field=payload)
    output = capsys.readouterr().out
    assert "fixture-credential" not in output
    record = _single_record(output)
    assert record["field"] == REDACTED
    assert record["event"] == "telemetry_seen"
    assert set(record) == {"event", "field", "level", "timestamp"}


def test_production_refuses_console_log_rendering() -> None:
    with pytest.raises(ValueError, match="HUMOHUNT_LOG_JSON"):
        Settings(env="production", log_json=False, secret_key=SecretStr("k" * 40))

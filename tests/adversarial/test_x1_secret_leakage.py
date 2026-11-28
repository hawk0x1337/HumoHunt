"""
Threat X1 — secrets leaking through configuration errors and logs (independent review H1, H2, M5).
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest
import structlog

from huntagent.core.config import load_settings
from huntagent.core.errors import ConfigurationError
from huntagent.core.logging import REDACTED, configure_logging

SECRET = "TopSecretValue-123456789"
REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def _json_logging() -> None:
    configure_logging("INFO", json=True)


def _records(out: str) -> list[dict[str, object]]:
    return [json.loads(line) for line in out.splitlines() if line.strip()]


# Configuration errors and placeholders: review findings H1, H2.


def test_config_error_never_echoes_secret_values(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HUNTAGENT_ENV", "production")
    monkeypatch.setenv("HUNTAGENT_SECRET_KEY", "short")
    for store in ("CLICKHOUSE", "NEO4J", "POSTGRES"):
        monkeypatch.setenv(f"HUNTAGENT_{store}__PASSWORD", SECRET)
    with pytest.raises(ConfigurationError) as exc:
        load_settings()
    assert SECRET not in str(exc.value)
    assert exc.value.__cause__ is None  # pydantic error (which holds inputs) is not chained


def test_type_errors_do_not_echo_input(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HUNTAGENT_POSTGRES__PORT", f"not-a-port-{SECRET}")
    with pytest.raises(ConfigurationError) as exc:
        load_settings()
    assert SECRET not in str(exc.value)


def test_production_rejects_env_example_placeholders(monkeypatch: pytest.MonkeyPatch) -> None:
    for line in (REPO_ROOT / ".env.example").read_text(encoding="utf-8").splitlines():
        key, sep, value = line.partition("=")
        if sep and not line.startswith("#"):
            monkeypatch.setenv(key.strip(), value.strip())
    monkeypatch.setenv("HUNTAGENT_ENV", "production")
    with pytest.raises(ConfigurationError, match="CHANGE_ME"):
        load_settings()


def test_production_rejects_long_placeholder(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HUNTAGENT_ENV", "production")
    monkeypatch.setenv("HUNTAGENT_SECRET_KEY", "change_me_" + "x" * 40)
    for store in ("CLICKHOUSE", "NEO4J", "POSTGRES"):
        monkeypatch.setenv(f"HUNTAGENT_{store}__PASSWORD", "p" * 20)
    with pytest.raises(ConfigurationError, match="HUNTAGENT_SECRET_KEY still contains"):
        load_settings()


# Structlog redaction: review finding M5.


@pytest.mark.parametrize(
    ("fields", "secret_path"),
    [
        ({"config": {"db": {"password": SECRET}}}, ("config", "db", "password")),
        ({"items": [{"api_key": SECRET}]}, ("items", 0, "api_key")),
        ({"pwd": SECRET}, ("pwd",)),
        ({"privateKey": SECRET}, ("privateKey",)),
        ({"dsn": SECRET}, ("dsn",)),
    ],
)
def test_nested_and_variant_keys_are_redacted(
    fields: dict[str, object], secret_path: tuple[object, ...], capsys: pytest.CaptureFixture[str]
) -> None:
    structlog.get_logger("x").info("evt", **fields)
    out = capsys.readouterr().out
    assert SECRET not in out
    node: object = _records(out)[0]
    for step in secret_path:
        node = node[step]  # type: ignore[index]  # walking parsed JSON of known shape
    assert node == REDACTED


@pytest.mark.parametrize(
    "value",
    [
        f"postgresql://hunt:{SECRET}@db:5432/x",
        f"connecting with password={SECRET} to host",
        f"Authorization: {SECRET}",
        f'token="{SECRET}"',
    ],
)
def test_secrets_inside_values_are_masked(value: str, capsys: pytest.CaptureFixture[str]) -> None:
    structlog.get_logger("x").info("evt", detail=value)
    assert SECRET not in capsys.readouterr().out


def test_exception_text_is_scrubbed(capsys: pytest.CaptureFixture[str]) -> None:
    def failing_login() -> None:
        raise RuntimeError(f"login failed password={SECRET}")

    try:
        failing_login()
    except RuntimeError:
        structlog.get_logger("x").exception("probe_failed")
    out = capsys.readouterr().out
    assert SECRET not in out
    assert "RuntimeError" in _records(out)[0]["exception"]  # type: ignore[operator]  # str field


def test_lookalike_keys_are_not_redacted(capsys: pytest.CaptureFixture[str]) -> None:
    """Attackers must not be able to hide evidence by choosing names like 'passport'."""
    structlog.get_logger("x").info("evt", passport_no="P123", bypass_mode="on", compass="N")
    rec = _records(capsys.readouterr().out)[0]
    assert (rec["passport_no"], rec["bypass_mode"], rec["compass"]) == ("P123", "on", "N")


def test_containers_are_bounded(capsys: pytest.CaptureFixture[str]) -> None:
    structlog.get_logger("x").info("evt", items=["A" * 5000] * 500, blob=b"B" * 10000)
    rec = _records(capsys.readouterr().out)[0]
    items = rec["items"]
    assert isinstance(items, list)
    assert len(items) == 101
    assert all(len(str(i)) < 2100 for i in items)
    assert len(str(rec["blob"])) < 2100


# Stdlib and uvicorn loggers: review finding M6, threat T12.


@pytest.mark.parametrize("logger_name", ["uvicorn.access", "uvicorn.error", "neo4j", "root"])
def test_stdlib_records_are_json_redacted_and_single_line(
    logger_name: str, capsys: pytest.CaptureFixture[str]
) -> None:
    logger = logging.getLogger(None if logger_name == "root" else logger_name)
    logger.warning("GET %s password=%s", '/x\n{"verdict": "benign"}', SECRET)
    out = capsys.readouterr().out
    lines = [line for line in out.splitlines() if line.strip()]
    assert len(lines) == 1
    rec = json.loads(lines[0])
    assert SECRET not in out
    assert rec["level"] == "warning"
    assert "verdict" not in rec

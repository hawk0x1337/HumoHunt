from __future__ import annotations

import json

import pytest
import structlog

from huntagent.core.logging import MAX_VALUE_LENGTH, REDACTED, configure_logging, redact_sensitive


def test_redacts_credential_keys() -> None:
    out = redact_sensitive(
        None,
        "info",
        {
            "event": "x",
            "db_password": "p",
            "Authorization": "Bearer t",
            "api_key": "k",
            "host": "h",
        },
    )
    assert out["db_password"] == REDACTED
    assert out["Authorization"] == REDACTED
    assert out["api_key"] == REDACTED
    assert out["host"] == "h"


def test_truncates_oversized_values() -> None:
    out = redact_sensitive(None, "info", {"event": "x", "cmdline": "A" * (MAX_VALUE_LENGTH + 500)})
    assert len(out["cmdline"]) < MAX_VALUE_LENGTH + 50
    assert "truncated 500" in out["cmdline"]


def test_json_output_is_single_line_and_escaped(capsys: pytest.CaptureFixture[str]) -> None:
    configure_logging("INFO", json=True)
    structlog.get_logger("t").info(
        "evt", field='line1\nline2 "quoted" {"forged": true}', token="s3cr3t"
    )
    line = capsys.readouterr().out.strip()
    assert "\n" not in line
    record = json.loads(line)
    assert record["field"].startswith("line1\nline2")
    assert record["token"] == REDACTED
    assert "forged" not in record

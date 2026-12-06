import io
import json
from datetime import UTC, datetime

from humohunt.data.pipeline import normalize_windows_ndjson


def test_process_command_credentials_are_redacted() -> None:
    record = {
        "EventID": 1,
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "Hostname": "fixture",
        "UtcTime": "2020-10-19 02:56:14.283",
        "ProcessId": "7",
        "Image": "a.exe",
        "CommandLine": "a.exe --password synthetic-marker",
    }
    result = normalize_windows_ndjson(
        io.BytesIO(json.dumps(record).encode()),
        source="fixture",
        tenant_id="test",
        ingest_time=datetime(2026, 1, 1, tzinfo=UTC),
    )
    event = result.events[0].ocsf
    assert event is not None
    assert event["process"]["cmd_line"] == "[REDACTED]"
    assert "synthetic-marker" not in json.dumps(event)

"""Deterministic quality and record-accounting workload."""

import json
from collections import Counter
from datetime import UTC, datetime
from io import BytesIO
from typing import Any

import structlog

from humohunt.data.pipeline import normalize_windows_ndjson
from humohunt.privacy import PrivacyMode

SYSMON = "Microsoft-Windows-Sysmon/Operational"
SECURITY = "Security"
RECORDS = (
    {
        "Channel": SYSMON,
        "EventID": 1,
        "ProcessId": 42,
        "Hostname": "a",
        "UtcTime": "2026-01-01 00:00:00",
    },
    {
        "Channel": SYSMON,
        "EventID": 1,
        "ProcessId": 42,
        "Hostname": "b",
        "UtcTime": "2026-01-01 00:00:00",
    },
    {
        "Channel": SYSMON,
        "EventID": 1,
        "ProcessId": 42,
        "Hostname": "a",
        "UtcTime": "2026-01-02 00:00:00",
    },
    {"Channel": SYSMON, "EventID": 3, "SourceIp": "bad", "DestinationPort": 65536},
    {"Channel": SECURITY, "EventID": 4624, "Version": 255},
    {
        "Channel": SECURITY,
        "EventID": 4688,
        "CommandLine": "fixture --password synthetic",
        "TimeCreated": "bad",
    },
    {"Channel": SYSMON, "EventID": 22, "QueryName": "example.test", "QueryStatus": {"drift": True}},
    {"Channel": "Unknown", "EventID": 1, "SourceName": "Unknown"},
    {"Channel": SYSMON, "EventID": 5},
)


def run(mode: PrivacyMode) -> dict[str, Any]:
    lines = [json.dumps(record).encode() for record in RECORDS]
    lines.extend([lines[0], b"{"])
    report = normalize_windows_ndjson(
        BytesIO(b"\n".join(lines) + b"\n"),
        source="synthetic",
        tenant_id="benchmark",
        ingest_time=datetime(2026, 1, 3, tzinfo=UTC),
        privacy_mode=mode,
    )
    mapped = sum(event.ocsf is not None for event in report.events)
    unmapped = len(report.events) - mapped
    quarantined = len(report.quarantine)
    duplicates = report.duplicate_count
    expected = (6, 2, 2, 1) if mode is PrivacyMode.STANDARD else (5, 3, 2, 1)
    actual = (mapped, unmapped, quarantined, duplicates)
    if actual != expected or sum(actual) != len(lines):
        raise RuntimeError(f"quality_accounting_mismatch: {mode}, {actual}, expected {expected}")
    qualities = [event.quality for event in report.events if event.quality is not None]
    return {
        "mode": mode,
        "input": len(lines),
        "mapped": mapped,
        "unmapped": unmapped,
        "quarantined": quarantined,
        "duplicates": duplicates,
        "timestamp_fallbacks": sum(quality.time_fallback for quality in qualities),
        "flags": dict(Counter(flag for quality in qualities for flag in quality.flags)),
        "field_actions": dict(
            Counter(action for quality in qualities for action in quality.field_actions.values())
        ),
    }


if __name__ == "__main__":
    structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(50))
    print(json.dumps([run(mode) for mode in PrivacyMode], indent=2))  # noqa: T201

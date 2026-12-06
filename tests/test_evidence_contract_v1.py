import json
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from humohunt.data.model import NormalizedEvent, TimeBasis
from humohunt.data.pipeline import normalize_windows_ndjson
from humohunt.privacy import PrivacyMode

INGEST = datetime(2026, 1, 2, tzinfo=UTC)
SYSMON = "Microsoft-Windows-Sysmon/Operational"


def normalize(fields: dict[str, Any], mode: PrivacyMode = PrivacyMode.STANDARD) -> NormalizedEvent:
    row = {"Channel": "Security", "EventID": 4688, "NewProcessId": "42", **fields}
    result = normalize_windows_ndjson(
        BytesIO(json.dumps(row).encode() + b"\n"),
        source="synthetic",
        tenant_id="lab",
        ingest_time=INGEST,
        privacy_mode=mode,
    )
    return result.events[0]


@pytest.mark.parametrize(
    ("field", "inputs", "mode", "state"),
    [
        ("NewProcessId", {}, PrivacyMode.STANDARD, "present"),
        ("TimeCreated", {}, PrivacyMode.STANDARD, "missing"),
        ("ParentProcessGuid", {}, PrivacyMode.STANDARD, None),
        (
            "NewProcessId",
            {"NewProcessId": "-1", "NewProcessName": "tool.exe"},
            PrivacyMode.STANDARD,
            "invalid",
        ),
        (
            "CommandLine",
            {"CommandLine": "fixture --password fake"},
            PrivacyMode.STANDARD,
            "redacted",
        ),
        ("CommandLine", {"CommandLine": "fixture --password fake"}, PrivacyMode.STRICT, "removed"),
        ("SubjectLogonId", {"SubjectLogonId": "0x812"}, PrivacyMode.STANDARD, "unsupported"),
        (
            "TargetUserName",
            {"EventID": 4624, "TargetUserName": "-", "TargetUserSid": "S-1-5-18"},
            PrivacyMode.STANDARD,
            "unknown",
        ),
    ],
)
def test_availability(
    field: str, inputs: dict[str, Any], mode: PrivacyMode, state: str | None
) -> None:
    event = normalize(inputs, mode)
    assert event.quality is not None
    assert event.quality.field_availability.get(field) == state
    assert "fixture --password fake" not in event.model_dump_json()


@pytest.mark.parametrize("mode", list(PrivacyMode))
def test_conflicting_canonical_provider(mode: PrivacyMode) -> None:
    event = normalize({"SourceName": "Microsoft-Windows-Sysmon"}, mode)
    assert event.ocsf is None
    assert event.quality is not None
    assert "provider_event_mismatch" in event.quality.flags


def test_target_session_not_creator_session() -> None:
    event = normalize({"SubjectLogonId": "0x123", "TargetLogonId": "0x456", "Version": 2})
    assert event.ocsf is not None
    assert event.ocsf["process"]["session"]["uid"] == "0x456"


@pytest.mark.parametrize(
    ("fields", "basis", "state"),
    [
        ({}, TimeBasis.MISSING, "missing"),
        ({"TimeCreated": "no timestamp"}, TimeBasis.MISSING, "invalid"),
        ({"TimeCreated": "2026-02-31T10:00:00Z"}, TimeBasis.MISSING, "invalid"),
        ({"TimeCreated": "2026-01-01T11:30:00.1234567+01:30"}, TimeBasis.RECORD_UTC, "present"),
    ],
)
def test_temporal_quality(fields: dict[str, Any], basis: TimeBasis, state: str) -> None:
    event = normalize(fields)
    assert event.quality is not None
    assert event.quality.field_availability["TimeCreated"] == state
    assert event.time_basis is basis
    if basis is TimeBasis.MISSING:
        assert event.event_time == INGEST
        assert event.quality.time_fallback and event.quality.clock_uncertain
    else:
        assert event.event_time == datetime(2026, 1, 1, 10, microsecond=123456, tzinfo=UTC)
        assert event.time_evidence.originals["TimeCreated"] == fields["TimeCreated"]


def test_disagreement_is_explicit() -> None:
    event = normalize(
        {
            "Channel": SYSMON,
            "EventID": 1,
            "ProcessId": 42,
            "UtcTime": "2026-01-01T10:00:00+01:00",
            "TimeCreated": "2026-01-01T10:00:00Z",
        }
    )
    assert event.event_time == datetime(2026, 1, 1, 9, tzinfo=UTC)
    assert event.quality is not None
    assert event.quality.clock_uncertain
    assert "source_times_disagree" in event.quality.flags


def test_contract_examples() -> None:
    directory = Path(__file__).parents[1] / "docs" / "evidence_v1"
    schema = json.loads((directory / "schema.json").read_text(encoding="utf-8"))
    assert schema == NormalizedEvent.model_json_schema()
    for name in ("mapped", "unmapped", "privacy_restricted", "legacy"):
        original = NormalizedEvent.model_validate_json((directory / f"{name}.json").read_bytes())
        assert NormalizedEvent.model_validate_json(original.model_dump_json()) == original
    future = json.loads((directory / "mapped.json").read_bytes())
    future["quality"]["schema_version"] = 2
    with pytest.raises(ValidationError, match="schema_version"):
        NormalizedEvent.model_validate(future)


def test_future_and_out_of_order_are_not_rewritten() -> None:
    rows = [
        {"Channel": "Security", "EventID": 4688, "NewProcessId": 42, "TimeCreated": time}
        for time in ("2026-01-03T10:00:00Z", "2026-01-01T10:00:00Z")
    ]
    payload = b"\n".join(json.dumps(row).encode() for row in rows) + b"\n"
    events = normalize_windows_ndjson(
        BytesIO(payload),
        source="synthetic",
        tenant_id="lab",
        ingest_time=INGEST,
        privacy_mode=PrivacyMode.STANDARD,
    ).events
    assert events[0].event_time > INGEST > events[1].event_time
    assert events[0].quality is not None
    assert events[0].quality.clock_uncertain
    assert "event_after_collection" in events[0].quality.flags

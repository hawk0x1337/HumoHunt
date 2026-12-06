import json
from datetime import UTC, datetime
from io import BytesIO

import pytest
from pydantic import ValidationError

from humohunt.data.identity import identify
from humohunt.data.model import NormalizedEvent
from humohunt.data.pipeline import normalize_windows_ndjson
from humohunt.data.windows.mapping import map_record
from humohunt.privacy import PrivacyMode

SYSMON = "Microsoft-Windows-Sysmon/Operational"


def test_network_maps_invalid_values_to_explicit_quality() -> None:
    draft = map_record(
        {"Channel": SYSMON, "EventID": 3, "SourceIp": "not_ip", "DestinationPort": "65536"}
    )
    assert draft.ocsf is not None
    assert draft.flags == [
        "source_version_unknown",
        "invalid_ip",
        "invalid_port",
        "direction_unknown",
    ]
    assert "connection_info" not in draft.ocsf


def test_unsupported_version_retained_without_projection() -> None:
    result = normalize_windows_ndjson(
        BytesIO(b'{"Channel":"Security","EventID":4688,"Version":255}\n'),
        source="fixture",
        tenant_id="test",
    )
    event = result.events[0]
    assert event.ocsf is None
    assert event.quality is not None
    assert event.quality.source_version == 255
    assert "unsupported_source_version" in event.quality.flags
    assert event.quality.time_fallback


def test_entity_resolution_is_conservative() -> None:
    process_guid = "9eba0122-abcd-0001-aaaa-bbbbbbbbbbbb"
    assert (
        identify("process", process_guid, scope="host-a").key
        != identify("process", process_guid, scope="host-b").key
    )
    assert identify("process", "42", scope="host-a").status == "ambiguous"
    assert identify("user", "administrator", scope="host-a").status == "ambiguous"
    assert identify("user", "S-1-5-18", scope="host-a").status == "observed"
    assert identify("session", "0x123", scope="host-a").key is None
    assert identify("session", "0x123", scope="host-a", epoch="boot-a").key


@pytest.mark.parametrize("channel", ["Security", "custom-private-channel"])
def test_strict_preserves_minimal_evidence(channel: str) -> None:
    record = {
        "Channel": channel,
        "EventID": 4688,
        "CommandLine": "fixture --password secret",
    }
    raw = json.dumps(record).encode() + b"\n"
    result = normalize_windows_ndjson(
        BytesIO(raw), tenant_id="tenant", source="lab", privacy_mode=PrivacyMode.STRICT
    )
    assert not result.quarantine
    event = result.events[0]
    assert event.ocsf is None
    assert event.quality is not None
    assert event.quality.time_fallback
    assert "secret" not in event.model_dump_json()
    assert "custom-private-channel" not in event.model_dump_json()
    payload = event.model_dump_json()
    assert NormalizedEvent.model_validate_json(payload).model_dump_json() == payload
    legacy = event.model_dump(mode="json")
    del legacy["quality"]
    assert NormalizedEvent.model_validate(legacy).event_id == event.event_id
    future = event.model_dump()
    future["quality"]["schema_version"] = 2
    with pytest.raises(ValidationError, match="schema_version"):
        NormalizedEvent.model_validate(future)


@pytest.mark.parametrize(
    "channel,code",
    [
        ("Security", 1102),
        ("Security", 4624),
        ("Security", 4625),
        ("Security", 4688),
        ("Security", 4689),
        (SYSMON, 1),
        (SYSMON, 3),
        (SYSMON, 5),
        (SYSMON, 10),
        (SYSMON, 11),
        (SYSMON, 22),
    ],
)
def test_version_and_missing_optional_fields(channel: str, code: int) -> None:
    base = {"Channel": channel, "EventID": code}
    missing = map_record(base)
    assert "source_version_unknown" in missing.flags
    explicit = map_record({**base, "Version": 255, "Unexpected": {"shape": True}})
    if channel == "Security":
        assert explicit.ocsf is None
        assert "unsupported_source_version" in explicit.flags
    else:
        assert explicit.ocsf == missing.ocsf
        assert "source_version_unverified" in explicit.flags


def test_evidence_identity_is_input_scoped() -> None:
    first = b'{"Channel":"Security","EventID":4688,"NewProcessId":"42"}\n'
    reframed = first.replace(b'"Channel":', b'"Channel": ')
    fixed = datetime(2025, 1, 1, tzinfo=UTC)

    def event(line: bytes, tenant: str) -> NormalizedEvent:
        return normalize_windows_ndjson(
            BytesIO(line),
            source="fixture",
            tenant_id=tenant,
            ingest_time=fixed,
            privacy_mode=PrivacyMode.STANDARD,
        ).events[0]

    known = event(first, "tenant")
    assert known.model_dump_json() == event(first, "tenant").model_dump_json()
    assert known.event_id != event(first, "other").event_id
    assert known.event_id != event(reframed, "tenant").event_id

"""
Threats T12 (forged events via record framing) and T13 (parser attacks) on the ingestion path.
"""

from __future__ import annotations

import contextlib
import io
import json
import time
from datetime import UTC, datetime
from typing import Any

from hypothesis import given, settings
from hypothesis import strategies as st

from huntagent.data.model import QuarantineReason, QuarantineRecord
from huntagent.data.ndjson import ParsedLine, ReadStats, iter_ndjson
from huntagent.data.ocsf import validate_event
from huntagent.data.pipeline import normalize_windows_ndjson
from huntagent.data.windows.mapping import MappingError, map_record

SYSMON_1 = {
    "EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational", "Hostname": "H1",
    "UtcTime": "2020-10-19 02:56:14.283", "ProcessId": "6772", "Image": "C:\\x\\a.exe",
    "CommandLine": "a.exe",
}  # fmt: skip


def _normalize(data: bytes) -> Any:
    return normalize_windows_ndjson(
        io.BytesIO(data), source="t", tenant_id="t1", ingest_time=datetime(2026, 1, 1, tzinfo=UTC)
    )


def _items(data: bytes, **kw: Any) -> tuple[list[ParsedLine | QuarantineRecord], ReadStats]:
    stats = ReadStats()
    return list(iter_ndjson(io.BytesIO(data), "t", stats, **kw)), stats


# T12: one physical record is never more than one event ------------------------------------------


def test_escaped_newline_in_value_does_not_create_events() -> None:
    forged = dict(SYSMON_1, CommandLine='a.exe\n{"EventID": 4624, "Channel": "Security"}')
    r = _normalize(json.dumps(forged).encode())
    assert len(r.events) == 1
    assert r.events[0].event_code == 1
    assert r.events[0].ocsf is not None
    assert r.events[0].ocsf["process"]["cmd_line"] == forged["CommandLine"]


def test_two_objects_on_one_line_are_one_quarantined_record() -> None:
    line = json.dumps(SYSMON_1) + json.dumps(dict(SYSMON_1, EventID=4624, Channel="Security"))
    r = _normalize(line.encode())
    assert r.events == []
    assert [q.reason for q in r.quarantine] == [QuarantineReason.INVALID_JSON]


def test_crlf_and_blank_lines() -> None:
    data = (json.dumps(SYSMON_1) + "\r\n\r\n" + json.dumps(dict(SYSMON_1, ProcessId="1"))).encode()
    r = _normalize(data)
    assert len(r.events) == 2 and r.read.blank == 1 and r.parse_rate == 1.0


def test_record_without_eventid_or_channel_is_quarantined_not_dropped() -> None:
    r = _normalize(json.dumps({"Hostname": "x"}).encode())
    assert r.events == []
    assert r.quarantine[0].reason is QuarantineReason.MISSING_REQUIRED_FIELD


# T13: limits and malformed input ----------------------------------------------------------------


def test_oversize_line_is_quarantined_and_reader_recovers() -> None:
    big = b'{"x": "' + b"A" * 5000 + b'"}'
    data = big + b"\n" + json.dumps(SYSMON_1).encode()
    items, stats = _items(data, max_line_bytes=1024)
    assert isinstance(items[0], QuarantineRecord) and items[0].reason is QuarantineReason.OVERSIZE
    assert len(items[0].raw_excerpt) <= 600
    assert isinstance(items[1], ParsedLine)
    assert stats.lines == 2


def test_deep_nesting_is_quarantined() -> None:
    nested = "[" * 200 + "]" * 200
    items, _ = _items(('{"a": ' + nested + "}").encode())
    assert isinstance(items[0], QuarantineRecord)


def test_invalid_utf8_is_decoded_with_flag() -> None:
    data = json.dumps(SYSMON_1).encode().replace(b"a.exe", b"a\xff\xfe.exe", 1)
    items, stats = _items(data)
    assert isinstance(items[0], ParsedLine)
    assert items[0].record.decode_errors
    assert stats.decode_errors == 1


@settings(max_examples=300, deadline=None)
@given(st.binary(max_size=4096))
def test_reader_never_raises_and_accounts_for_every_line(data: bytes) -> None:
    items, stats = _items(data, max_line_bytes=512)
    assert stats.records + stats.quarantined + stats.blank == stats.lines
    assert len(items) == stats.records + stats.quarantined
    assert stats.records <= data.count(b"\n") + 1


_json_scalar = st.one_of(st.none(), st.booleans(), st.integers(), st.floats(allow_nan=False),
                         st.text(max_size=64))  # fmt: skip
_records = st.dictionaries(
    st.sampled_from(["EventID", "Channel", "Hostname", "ProcessId", "NewProcessId", "UtcTime",
                     "TimeCreated", "EventTime", "Image", "GrantedAccess", "LogonType", "Hashes",
                     "TargetLogonId", "SourcePort", "QueryResults", "User", "@timestamp"]),
    st.one_of(_json_scalar, st.sampled_from(
        ["1", "10", "4624", "4688", "1102", "Security", "Microsoft-Windows-Sysmon/Operational",
         "0x1a74", "-", "{00000000-0000-0000-0000-000000000000}", "2020-10-19 02:56:14.283"])),
)  # fmt: skip


@settings(max_examples=400, deadline=None)
@given(_records)
def test_mapper_never_crashes_on_hostile_records(record: dict[str, Any]) -> None:
    with contextlib.suppress(MappingError):  # the only exception the mapper may raise
        map_record(record)


@settings(max_examples=150, deadline=None)
@given(st.lists(_records, max_size=20))
def test_pipeline_never_emits_invalid_ocsf(records: list[dict[str, Any]]) -> None:
    data = "\n".join(json.dumps(r) for r in records).encode()
    r = _normalize(data)
    # Every input record is accounted for: an event, a quarantine entry, or a recorded duplicate.
    assert len(r.events) + len(r.quarantine) + r.duplicate_count == len(records)
    for event in r.events:
        if event.ocsf is not None:
            assert validate_event(event.ocsf) == []


def test_pathological_regex_input_is_fast() -> None:
    hostile = {
        **SYSMON_1,
        "UtcTime": "2020-10-19 02:56:14." + "9" * 100_000,
        "Hashes": "MD5=" + "a" * 100_000,
        "ProcessGuid": "{" + "a-" * 50_000 + "}",
    }
    start = time.perf_counter()
    _normalize(json.dumps(hostile).encode())
    assert time.perf_counter() - start < 1.0

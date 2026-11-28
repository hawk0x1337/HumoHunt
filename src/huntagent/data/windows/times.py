"""
Time field extraction for Windows records. Observed formats in real collector output (OTRF):

- Sysmon ``UtcTime``      ``2020-10-19 02:56:14.283``      naive text, defined by Sysmon as UTC
- ``TimeCreated``         ``2020-10-18 10:56:14.283``      naive LOCAL in one collector
                          ``2020-12-19T07:00:22.238Z``     aware UTC in another
- ``EventTime``           ``2020-08-06 03:56:28``          naive local (NXLog)
- ``@timestamp``          ``2020-08-06T07:56:29.925Z``     aware, set by the shipper

Every value is kept (``TimeEvidence``); none is trusted blindly. Windows can emit 7 fractional
digits; they are truncated to microseconds.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

from huntagent.data.model import TimeEvidence

_TS = re.compile(
    r"(?P<date>\d{4}-\d{2}-\d{2})[ T](?P<time>\d{2}:\d{2}:\d{2})(?:\.(?P<frac>\d{1,9}))?"
    r"(?P<tz>Z|[+-]\d{2}:?\d{2})?"
)


def parse_timestamp(value: Any) -> datetime | None:
    """Parses the formats above. Returns aware datetimes only when the text carries a zone."""
    if not isinstance(value, str):
        return None
    match = _TS.fullmatch(value.strip())
    if match is None:
        return None
    frac = (match.group("frac") or "0")[:6].ljust(6, "0")
    tz = match.group("tz")
    iso = f"{match.group('date')}T{match.group('time')}.{frac}"
    if tz:
        iso += "+00:00" if tz == "Z" else (tz if ":" in tz else f"{tz[:3]}:{tz[3:]}")
    try:
        return datetime.fromisoformat(iso)
    except ValueError:
        return None


def extract_time_evidence(record: dict[str, Any]) -> TimeEvidence:
    originals: dict[str, str] = {}
    for key in ("UtcTime", "TimeCreated", "EventTime", "@timestamp"):
        value = record.get(key)
        if isinstance(value, str) and value.strip():
            originals[key] = value.strip()[:64]

    host_utc = parse_timestamp(originals.get("UtcTime"))
    if host_utc is not None:
        host_utc = host_utc.replace(tzinfo=UTC) if host_utc.tzinfo is None else host_utc
    collector = parse_timestamp(originals.get("@timestamp"))
    if collector is not None and collector.tzinfo is None:
        collector = None  # a zone-less shipper time is not trustworthy as a reference
    return TimeEvidence(
        host_utc=host_utc,
        record_time=parse_timestamp(originals.get("TimeCreated")),
        local_time=parse_timestamp(originals.get("EventTime")),
        collector_time=collector,
        originals=originals,
    )


def naive_local(evidence: TimeEvidence) -> tuple[str, datetime] | None:
    """The record's zone-less local time, if any, with the field it came from."""
    if evidence.record_time is not None and evidence.record_time.tzinfo is None:
        return "TimeCreated", evidence.record_time
    if evidence.local_time is not None and evidence.local_time.tzinfo is None:
        return "EventTime", evidence.local_time
    return None

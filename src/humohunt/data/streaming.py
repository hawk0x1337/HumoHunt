"""Two passes over an immutable, seekable input. Synchronous sinks own emitted records."""

from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import IO

from humohunt.data.model import (
    NormalizedEvent,
    QuarantineReason,
    QuarantineRecord,
    TimeBasis,
    TimeEvidence,
    make_event_id,
)
from humohunt.data.ndjson import ParsedLine, ReadStats, iter_ndjson
from humohunt.data.pipeline import NormalizationResult, _finish_record, _quarantine
from humohunt.data.timeline import TimeReport, detect_skew, estimate_offsets, resolve
from humohunt.data.windows.mapping import MappingError, map_record
from humohunt.data.windows.times import extract_time_evidence, naive_local
from humohunt.data.windows.values import clean, to_int
from humohunt.privacy import (
    MASK,
    PrivacyMode,
    PrivacyStats,
    resolve_mode,
    sanitize_record,
    sensitive_text,
)


class StateLimitError(RuntimeError):
    """The sink may contain a prefix. No completion summary is returned."""


@dataclass
class StreamSummary:
    events: int
    duplicates: int
    quarantine: int
    read: ReadStats
    time: TimeReport
    privacy: PrivacyStats
    mapped_by_code: Counter[str]
    unmapped_by_code: Counter[str]


Sink = Callable[[str, NormalizedEvent | QuarantineRecord | tuple[str, int]], None]


def _samples(
    stream: IO[bytes], source: str, mode: PrivacyMode, max_time_samples: int
) -> Iterator[tuple[str, TimeEvidence]]:
    count = 0
    stats = PrivacyStats()
    for item in iter_ndjson(stream, source, ReadStats()):
        if not isinstance(item, ParsedLine):
            continue
        # Missing UTC/local pairs cannot contribute to an offset.
        if not item.obj.get("UtcTime") or not (
            item.obj.get("TimeCreated") or item.obj.get("EventTime")
        ):
            continue
        safe = sanitize_record(item.obj, mode, stats)
        host = clean(safe.get("Hostname"))
        if (
            not host
            or not clean(safe.get("Channel"))
            or to_int(safe.get("EventID"), allow_zero=True) is None
        ):
            continue
        ev = extract_time_evidence(safe)
        if ev.host_utc and naive_local(ev):
            count += 1
            if count > max_time_samples:
                raise StateLimitError("offset sample limit exceeded")
            yield host, ev


def _validate_input(stream: IO[bytes], max_unique: int, max_time_samples: int) -> None:
    if any(type(limit) is not int or limit < 1 for limit in (max_unique, max_time_samples)):
        raise ValueError("state limits must be positive integers")
    if not stream.seekable():
        raise ValueError("streaming requires immutable seekable input")


def stream_windows_ndjson(
    stream: IO[bytes],
    emit: Sink,
    *,
    source: str,
    tenant_id: str,
    ingest_time: datetime | None = None,
    privacy_mode: PrivacyMode | None = None,
    max_unique: int = 100_000,
    max_time_samples: int = 4096,
) -> StreamSummary:
    """Call emit in input order. Only normal return signals complete processing."""
    _validate_input(stream, max_unique, max_time_samples)
    start = stream.tell()
    mode = resolve_mode(privacy_mode)
    ingest = ingest_time or datetime.now(UTC)
    if mode is PrivacyMode.STRICT or sensitive_text(source):
        source = MASK
    report = NormalizationResult()

    report.time.offsets = estimate_offsets(_samples(stream, source, mode, max_time_samples))
    stream.seek(start)
    seen: set[str] = set()
    skew: list[tuple[str, TimeEvidence, datetime, TimeBasis]] = []
    summary = StreamSummary(
        0,
        0,
        0,
        report.read,
        report.time,
        report.privacy,
        report.mapped_by_code,
        report.unmapped_by_code,
    )
    for item in iter_ndjson(stream, source, report.read):
        if isinstance(item, QuarantineRecord):
            emit("quarantine", item)
            summary.quarantine += 1
            continue
        safe = sanitize_record(item.obj, mode, report.privacy)
        try:
            draft = map_record(safe, dict(report.privacy.field_actions))
            draft.privacy_mode = mode.value
        except MappingError as exc:
            reason = QuarantineReason.MISSING_REQUIRED_FIELD
            report.read.quarantine(reason)
            emit("quarantine", _quarantine(item.record, reason, str(exc)))
            summary.quarantine += 1
            continue
        eid = make_event_id(tenant_id, draft.source_type, item.record.raw_sha256)
        if eid in seen:
            emit("duplicate", (eid, item.record.line_no))
            summary.duplicates += 1
            continue
        if len(seen) >= max_unique:
            raise StateLimitError("unique event limit exceeded")
        seen.add(eid)
        evidence = extract_time_evidence(safe)
        stamp, basis, offset = resolve(draft.host, evidence, report.time.offsets, ingest)
        if draft.host and (
            evidence.collector_time
            or (evidence.host_utc and evidence.record_time and evidence.record_time.tzinfo)
        ):
            if len(skew) >= max_time_samples:
                raise StateLimitError("skew sample limit exceeded")
            skew.append((draft.host, evidence, stamp, basis))
        report.time.basis_counts[basis.value] = report.time.basis_counts.get(basis.value, 0) + 1
        _finish_record(
            report,
            item.record,
            draft,
            evidence,
            tenant_id=tenant_id,
            ingest=ingest,
            event_id=eid,
            event_time=stamp,
            basis=basis,
            offset=offset,
        )
        if report.events:
            emit("event", report.events.pop())
            summary.events += 1
        else:
            emit("quarantine", report.quarantine.pop())
            summary.quarantine += 1
    report.time.skews = detect_skew(skew)
    return summary
